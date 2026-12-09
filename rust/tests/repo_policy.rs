//! Repository rules that used to live only in maintainer docs: CI never lends credentials or the
//! self-hosted runner to untrusted code, no secret is committed, and the runner host is set up and
//! switched back to hosted runners by `rust/ci/runner-host.sh`, not by hand.
mod program;
use regex::Regex;
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn workflows() -> Vec<(String, String)> {
    let dir = repo().join(".github/workflows");
    let mut files: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "yml" || x == "yaml"))
        .map(|p| {
            let text = fs::read_to_string(&p).unwrap();
            (p.file_name().unwrap().to_string_lossy().into_owned(), text)
        })
        .collect();
    files.sort();
    assert!(!files.is_empty());
    files
}

/// Each job under `jobs:` with its own lines.
fn jobs(text: &str) -> Vec<(String, Vec<&str>)> {
    let header = Regex::new(r"^  ([A-Za-z0-9_-]+):\s*$").unwrap();
    let mut out: Vec<(String, Vec<&str>)> = Vec::new();
    let mut in_jobs = false;
    for line in text.lines() {
        if !line.starts_with(' ') && !line.is_empty() && !line.starts_with('#') {
            in_jobs = line.trim_end() == "jobs:";
            continue;
        }
        if !in_jobs {
            continue;
        }
        if let Some(c) = header.captures(line) {
            out.push((c[1].to_string(), Vec::new()));
        } else if let Some((_, lines)) = out.last_mut() {
            lines.push(line);
        }
    }
    out
}

fn value<'a>(lines: &[&'a str], key: &str) -> Option<&'a str> {
    let prefix = format!("{key}:");
    lines
        .iter()
        .find_map(|l| l.trim_start().strip_prefix(prefix.as_str()))
        .map(str::trim)
}

fn hosted_label(label: &str) -> bool {
    Regex::new(r"^'?(ubuntu|windows|macos)-[A-Za-z0-9.]+'?$")
        .unwrap()
        .is_match(label)
}

/// Whether a `runs-on` value keeps fork pull requests on a GitHub-hosted label.
fn fork_safe(runs_on: &str, jobs: &[(String, Vec<&str>)]) -> bool {
    if hosted_label(runs_on) {
        return true;
    }
    let Some(expr) = runs_on
        .strip_prefix("${{")
        .and_then(|e| e.strip_suffix("}}"))
        .map(str::trim)
    else {
        return false;
    };
    if let Some(rest) = expr.strip_prefix("github.event.pull_request.head.repo.fork && ") {
        return rest.split(" || ").next().is_some_and(hosted_label);
    }
    let output = Regex::new(r"^needs\.([A-Za-z0-9_-]+)\.outputs\.([A-Za-z0-9_-]+)$").unwrap();
    output.captures(expr).is_some_and(|c| {
        jobs.iter()
            .find(|(name, _)| *name == c[1])
            .and_then(|(_, lines)| value(lines, &c[2]))
            .is_some_and(|v| fork_safe(v, jobs))
    })
}

fn triggers_on_pull_request(text: &str) -> bool {
    let mut in_on = false;
    for line in text.lines() {
        if !line.starts_with(' ') && !line.is_empty() {
            in_on = line.starts_with("on:");
            if in_on && line.contains("pull_request") {
                return true;
            }
        } else if in_on && line.trim_start().starts_with("pull_request") {
            return true;
        }
    }
    false
}

#[test]
fn no_committed_cargo_config_links_with_mold() {
    // Cargo applies the config of the build directory and every parent: these are the builds here.
    let mut checked = 0;
    for dir in ["", "rust", "rust/ci/controller"] {
        for name in ["config", "config.toml"] {
            let path = repo().join(dir).join(".cargo").join(name);
            if let Ok(text) = fs::read_to_string(&path) {
                checked += 1;
                assert!(
                    !text.contains("mold"),
                    "{}: mold breaks every machine without it; set it in your own ~/.cargo/config.toml",
                    path.display()
                );
            }
        }
    }
    assert!(checked > 0, "rust/.cargo/config.toml is expected");
}

#[test]
fn pull_request_jobs_keep_forks_on_github_hosted_runners() {
    let mut checked = 0;
    for (file, text) in workflows() {
        if !triggers_on_pull_request(&text) {
            continue;
        }
        let jobs = jobs(&text);
        for (job, lines) in &jobs {
            let runs_on =
                value(lines, "runs-on").unwrap_or_else(|| panic!("{file} {job}: no runs-on"));
            checked += 1;
            assert!(
                fork_safe(runs_on, &jobs),
                "{file} job {job}: runs-on `{runs_on}` can send a fork pull request to the self-hosted runner; \
                 start it with `github.event.pull_request.head.repo.fork && 'ubuntu-24.04' ||`"
            );
        }
    }
    assert!(checked > 0);
}

#[test]
fn jobs_that_read_secrets_run_on_github_hosted_runners() {
    let mut checked = 0;
    for (file, text) in workflows() {
        for (job, lines) in jobs(&text) {
            let reads_secrets = lines.iter().any(|l| {
                l.match_indices("secrets.")
                    .any(|(i, _)| !l[i..].starts_with("secrets.GITHUB_TOKEN"))
            });
            if !reads_secrets {
                continue;
            }
            checked += 1;
            let runs_on = value(&lines, "runs-on").unwrap_or_default();
            assert!(
                hosted_label(runs_on),
                "{file} job {job} reads repository secrets (the release signing key) and must name a \
                 GitHub-hosted label, never a variable or the self-hosted runner: `{runs_on}`"
            );
        }
    }
    assert!(
        checked > 0,
        "the release workflow's signing job reads secrets"
    );
}

#[test]
fn workflows_hold_no_literal_credentials() {
    let key = Regex::new(
        r"(?i)^\s*-?\s*([A-Za-z0-9_-]*(token|secret|password|api[_-]?key|private[_-]?key)[A-Za-z0-9_-]*)\s*:\s*(.*)$",
    )
    .unwrap();
    let mut files = workflows();
    files.push((
        "action.yml".into(),
        fs::read_to_string(repo().join("action.yml")).unwrap(),
    ));
    for (file, text) in files {
        for (n, line) in text.lines().enumerate() {
            let Some(c) = key.captures(line) else {
                continue;
            };
            let v = c[3].trim().trim_matches(['"', '\'']);
            // Permission scopes (id-token: write) and block values are not credentials.
            if v.is_empty()
                || v.starts_with("${{")
                || matches!(v, "read" | "write" | "none" | "|" | ">")
            {
                continue;
            }
            panic!(
                "{file}:{}: `{}` has a literal value; pass credentials as `${{{{ secrets.NAME }}}}` \
                 (no CI runner or other API key belongs in a workflow)",
                n + 1,
                &c[1]
            );
        }
    }
}

#[test]
fn the_repository_holds_no_secrets() {
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .args([
            "secrets",
            "--json",
            "--exclude",
            "target",
            "--exclude",
            "node_modules",
        ])
        .arg(repo())
        .output()
        .unwrap();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    // The scan prints locations and fingerprints only, never a secret.
    assert_eq!(
        output.status.code(),
        Some(0),
        "vorda secrets found keys or tokens in the repository; move them out (fixtures build theirs at run time): {}",
        result["findings"]
    );
    assert!(result["files_scanned"].as_u64().unwrap() > 500, "{result}");
}

#[test]
fn the_repository_workflows_pass_vorda_workflows() {
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .args(["workflows", "--json"])
        .arg(repo().join(".github/workflows"))
        .env(
            "VORDA_ADVISORY_DB_DIR",
            concat!(env!("CARGO_TARGET_TMPDIR"), "/no-advisory-db"),
        )
        .output()
        .unwrap();
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "vorda workflows reported findings or errors in .github/workflows: {result}"
    );
    assert_eq!(result["findings"], serde_json::json!([]), "{result}");
    assert_eq!(result["errors"], serde_json::json!([]), "{result}");
    assert!(result["files_scanned"].as_u64().unwrap() >= 4, "{result}");
}

/// The search path with `dir` first, so stubs there replace host tools.
fn path_with(dir: &Path) -> String {
    format!("{}:{}", dir.display(), std::env::var("PATH").unwrap())
}

fn stub(dir: &Path, name: &str, body: &str) {
    let path = dir.join(name);
    program::write(&path, format!("#!/bin/sh\n{body}\n"));
}

#[cfg(unix)]
#[test]
fn sandbox_hides_hosting_credentials_from_source_jobs() {
    let temp = tempfile::tempdir().unwrap();
    let bin = temp.path().join("bin");
    fs::create_dir(&bin).unwrap();
    // A stand-in bwrap that runs the sandboxed command without a namespace.
    stub(
        &bin,
        "bwrap",
        r#"while [ "$1" != -- ]; do shift; done; shift; exec "$@""#,
    );
    let out = Command::new("bash")
        .arg("-c")
        .arg(
            "source rust/ci/sandbox.sh; GH_TOKEN=leak GITHUB_TOKEN=leak SSH_AUTH_SOCK=leak \
             PROVIDER_API_KEY=leak HOSTING_API_KEY=leak KEEP=kept sandbox_bwrap env",
        )
        .current_dir(repo())
        .env("PATH", path_with(&bin))
        .output()
        .unwrap();
    let env = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(env.contains("KEEP=kept"), "{env}");
    assert!(
        !env.contains("leak"),
        "a credential reached the sandbox:\n{env}"
    );
}

struct RunnerHost {
    temp: tempfile::TempDir,
}

impl RunnerHost {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let runner = root.join("home/actions-runner-vorda");
        fs::create_dir_all(runner.join("bin")).unwrap();
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("scratch")).unwrap();
        stub(&runner.join("bin"), "runsvc.sh", "exit 0");
        stub(&runner, "config.sh", r#"echo "config.sh $*" >> "$LOG""#);
        fs::write(
            runner.join(".env"),
            "LANG=C.UTF-8\nVORDA_RUNNER_TARGET_DIR=/old\n",
        )
        .unwrap();
        for tool in ["systemctl", "loginctl", "gio"] {
            stub(
                &root.join("bin"),
                tool,
                &format!(r#"echo "{tool} $*" >> "$LOG""#),
            );
        }
        stub(
            &root.join("bin"),
            "gh",
            r#"echo "gh $*" >> "$LOG"
case "$*" in
*remove-token*) echo FAKE-REMOVE-TOKEN ;;
"repo view"*) echo Owner/vorda ;;
"api --paginate repos/Owner/vorda/actions/variables "*)
  case "${GH_DELETE:-ok}" in
  missing) ;;
  hidden) echo "gh: Not Found (HTTP 404)" >&2; exit 1 ;;
  *) printf 'VORDA_LINUX_RUNNER\nOTHER\nVORDA_LIGHT_RUNNER\nVORDA_CARGO_BUILD_JOBS\n' ;;
  esac ;;
"variable delete"*)
  case "${GH_DELETE:-ok}" in
  missing|hidden) echo "failed to delete variable: HTTP 404: Not Found (https://api.github.com/x)" >&2; exit 1 ;;
  denied) echo "failed to delete variable: HTTP 403: Resource not accessible by integration" >&2; exit 1 ;;
  esac ;;
esac"#,
        );
        Self { temp }
    }

    /// Runs the script with GitHub answering as `gh_delete` says, whatever its exit status: `ok`
    /// (every runner variable is set and deletes), `missing` (none is set), `hidden` (HTTP 404 for
    /// every request, as for a private repository the caller cannot see) or `denied` (the
    /// variables are listed but each delete gets HTTP 403).
    fn output(&self, args: &str, gh_delete: &str) -> Output {
        let root = self.temp.path();
        let mut cmd = Command::new("bash");
        cmd.arg(repo().join("rust/ci/runner-host.sh"))
            .args(args.split_whitespace())
            .env("HOME", root.join("home"))
            .env("LOG", root.join("log"))
            .env("USER", "runner")
            .env("GH_DELETE", gh_delete)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("VORDA_RUNNER_REPO")
            .env("PATH", path_with(&root.join("bin")));
        cmd.output().unwrap()
    }

    fn run(&self, args: &str) -> Output {
        let out = self.output(args, "ok");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn read(&self, path: &str) -> String {
        fs::read_to_string(self.temp.path().join(path)).unwrap_or_default()
    }
}

#[cfg(unix)]
#[test]
fn runner_host_install_renders_the_unit_and_job_environment() {
    let host = RunnerHost::new();
    let scratch = host.temp.path().join("scratch");
    host.run(&format!("install {}", scratch.display()));
    let unit = host.read("home/.config/systemd/user/actions-runner-vorda.service");
    let s = scratch.display();
    assert!(!unit.contains("@SCRATCH@"), "{unit}");
    for line in [
        format!("Environment=HOME={s}/actions-runner-vorda/home"),
        format!("ExecStartPre=/usr/bin/mountpoint -q {s}"),
        // The controller bootstrap refuses sources that are not mode 644.
        "UMask=0022".into(),
        "ExecStart=%h/actions-runner-vorda/bin/runsvc.sh".into(),
        "Restart=always".into(),
    ] {
        assert!(unit.lines().any(|l| l == line), "missing {line}:\n{unit}");
    }
    // Jobs get PATH from .path, so it must match the unit.
    let path = host.read("home/actions-runner-vorda/.path");
    assert!(
        unit.contains(&format!("Environment=PATH={}", path.trim())),
        "{path}"
    );
    assert!(
        path.starts_with(&format!("{s}/actions-runner-vorda/home/.cargo/bin:")),
        "{path}"
    );
    assert_eq!(
        host.read("home/actions-runner-vorda/.env"),
        format!("LANG=C.UTF-8\nVORDA_RUNNER_TARGET_DIR={s}/actions-runner-vorda/target\n")
    );
    let log = host.read("log");
    for call in [
        "systemctl --user daemon-reload",
        "systemctl --user enable --now actions-runner-vorda",
        "loginctl enable-linger runner",
    ] {
        assert!(log.lines().any(|l| l == call), "missing {call}:\n{log}");
    }
}

#[cfg(unix)]
#[test]
fn runner_host_use_hosted_deletes_every_runner_variable_the_workflows_read() {
    let host = RunnerHost::new();
    host.run("use-hosted");
    let deleted: BTreeSet<String> = host
        .read("log")
        .lines()
        .filter_map(|l| l.strip_prefix("gh variable delete "))
        .map(|l| {
            assert!(l.ends_with(" --repo Owner/vorda"), "{l}");
            l.split(' ').next().unwrap().to_string()
        })
        .collect();
    let var = Regex::new(r"vars\.([A-Z0-9_]+)").unwrap();
    let read: BTreeSet<String> = workflows()
        .iter()
        .flat_map(|(_, text)| {
            var.captures_iter(text)
                .map(|c| c[1].to_string())
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(
        deleted, read,
        "use-hosted must reset every repository variable the workflows read"
    );
}

/// A variable the repository's own listing lacks is already reset. Every failed request fails
/// `use-hosted` loudly and never reports success, because workflows would otherwise stay on the
/// self-hosted runner while the operator thinks the fallback worked. That includes HTTP 404,
/// which GitHub also returns for a private repository the caller cannot see.
#[cfg(unix)]
#[test]
fn runner_host_use_hosted_fails_unless_every_variable_is_gone() {
    let host = RunnerHost::new();
    let out = host.output("use-hosted", "ok");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(
        stderr.contains("workflows use GitHub-hosted runners"),
        "{stderr}"
    );

    let out = host.output("use-hosted", "missing");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert_eq!(stderr.matches("was not set").count(), 3, "{stderr}");

    for (answer, says) in [
        (
            "hidden",
            "could not list the repository variables of Owner/vorda",
        ),
        ("denied", "could not delete VORDA_LINUX_RUNNER"),
    ] {
        let out = host.output("use-hosted", answer);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "{answer}: a failed request must fail:\n{stderr}"
        );
        assert!(stderr.contains(says), "{answer}: {stderr}");
        assert!(stderr.contains("use-hosted failed"), "{answer}: {stderr}");
        assert!(!stderr.contains("was not set"), "{answer}: {stderr}");
        assert!(
            !stderr.contains("GitHub-hosted runners"),
            "{answer}: {stderr}"
        );
    }
}

#[cfg(unix)]
#[test]
fn runner_host_remove_unregisters_without_printing_the_token() {
    let host = RunnerHost::new();
    let out = host.run("remove");
    let printed = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!printed.contains("FAKE-REMOVE-TOKEN"), "{printed}");
    let log = host.read("log");
    assert!(
        log.contains("gh api -X POST repos/Owner/vorda/actions/runners/remove-token"),
        "{log}"
    );
    assert!(
        log.contains("config.sh remove --token FAKE-REMOVE-TOKEN"),
        "{log}"
    );
    assert!(
        log.contains("systemctl --user disable --now actions-runner-vorda"),
        "{log}"
    );
    assert!(log.contains("gio trash"), "{log}");
}

/// The Terraform finding builder serves every rule: it reads what a rule needs (its anchor) as
/// data and never asks which check a rule is, so a new rule adds a table entry, not a branch.
#[test]
fn the_shared_terraform_finding_builder_never_branches_on_one_check() {
    let source = fs::read_to_string(repo().join("rust/src/scanner/iac/terraform.rs")).unwrap();
    let start = source
        .find("    fn finding(")
        .expect("File::finding in terraform.rs");
    let end = start
        + source[start..]
            .find("\n    }\n")
            .expect("end of File::finding");
    let body = &source[start..end];
    assert!(
        !body.contains("Check::"),
        "File::finding branches on a check:\n{body}"
    );
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// Every repository doc that the binary, the install scripts, the action or the site points
/// readers to exists, so pruning docs never leaves a shipped pointer dangling.
#[test]
fn shipped_files_name_only_docs_that_exist() {
    let root = repo();
    let mut files = Vec::new();
    rust_sources(&root.join("rust/src"), &mut files);
    files.extend(["install.sh", "install.ps1", "action.yml"].map(|name| root.join(name)));
    for entry in fs::read_dir(root.join("docs")).unwrap() {
        let path = entry.unwrap().path();
        if path
            .extension()
            .is_some_and(|ext| ext == "js" || ext == "html")
        {
            files.push(path);
        }
    }
    let mention = Regex::new(r"(\S*?)\b(docs/[A-Za-z0-9_/-]+\.md)").unwrap();
    let mut missing = BTreeSet::new();
    for file in &files {
        let rust = file.extension().is_some_and(|ext| ext == "rs");
        for line in fs::read_to_string(file).unwrap().lines() {
            if rust && line.trim_start().starts_with("//") {
                continue;
            }
            for found in mention.captures_iter(line) {
                let prefix = &found[1];
                let elsewhere = prefix.contains("://") && !prefix.ends_with("/blob/main/");
                if !elsewhere && !root.join(&found[2]).is_file() {
                    missing.insert(format!("{} names {}", file.display(), &found[2]));
                }
            }
        }
    }
    let manifest = fs::read_to_string(root.join("rust/Cargo.toml")).unwrap();
    if let Some(readme) = Regex::new(r#"(?m)^readme = "([^"]+)""#)
        .unwrap()
        .captures(&manifest)
    {
        if !root.join("rust").join(&readme[1]).is_file() {
            missing.insert(format!("rust/Cargo.toml readme {}", &readme[1]));
        }
    }
    assert!(
        missing.is_empty(),
        "shipped files point to missing docs: {missing:#?}"
    );
}

fn walk_markdown(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            let name = path.file_name().unwrap_or_default();
            if name != "target" && name != "node_modules" && name != ".git" {
                walk_markdown(&path, out);
            }
        } else if path.extension().is_some_and(|ext| ext == "md") {
            out.push(path);
        }
    }
}

/// The Markdown files git tracks, so untracked notes and ignored build output never fail the
/// check. Outside a git checkout (a source archive) every Markdown file is checked instead.
fn markdown_files(root: &Path) -> Vec<PathBuf> {
    let listed = Command::new("git")
        .args(["ls-files", "-z", "--", "*.md"])
        .current_dir(root)
        .output();
    match listed {
        Ok(out) if out.status.success() => out
            .stdout
            .split(|byte| *byte == 0)
            .filter(|name| !name.is_empty())
            .map(|name| root.join(String::from_utf8(name.to_vec()).unwrap()))
            .filter(|path| path.is_file())
            .collect(),
        _ => {
            let mut files = Vec::new();
            walk_markdown(root, &mut files);
            files
        }
    }
}

/// `text` with every fenced code block's lines blanked, so line numbers stay the same.
fn without_fences(text: &str) -> String {
    let fence = Regex::new(r"^ {0,3}(`{3,}|~{3,})").unwrap();
    let mut open: Option<String> = None;
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let marker = fence.captures(line).map(|c| c[1].to_string());
        let blank = match (&open, marker) {
            (None, Some(m)) => {
                open = Some(m);
                true
            }
            (Some(o), Some(m)) if m.starts_with(&o[..1]) && m.len() >= o.len() => {
                open = None;
                true
            }
            (Some(_), _) => true,
            (None, None) => false,
        };
        if blank {
            out.push_str(if line.ends_with('\n') { "\n" } else { "" });
        } else {
            out.push_str(line);
        }
    }
    out
}

/// A CommonMark link destination at the start of `rest`, after the spaces, tabs and at most one
/// line ending that may come before it: `<...>` on one line, or a run without spaces or control
/// characters whose parentheses balance, with backslash escapes.
fn destination(rest: &str) -> Option<String> {
    let mut chars = rest.char_indices().peekable();
    let mut newlines = 0;
    while let Some(&(_, c)) = chars.peek() {
        match c {
            ' ' | '\t' => {}
            '\n' if newlines == 0 => newlines += 1,
            '\r' => {}
            _ => break,
        }
        chars.next();
    }
    let (start, first) = chars.next()?;
    if first == '<' {
        let body = &rest[start + 1..];
        let end = body.find(['>', '\n'])?;
        return (body.as_bytes()[end] == b'>').then(|| body[..end].to_string());
    }
    let mut depth = 0usize;
    let mut out = String::new();
    let mut escaped = false;
    for c in rest[start..].chars() {
        if escaped {
            out.push(c);
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            '(' => {
                depth += 1;
                out.push(c);
            }
            ')' if depth == 0 => break,
            ')' => {
                depth -= 1;
                out.push(c);
            }
            c if c.is_whitespace() || c.is_control() => break,
            c => out.push(c),
        }
    }
    (!out.is_empty()).then_some(out)
}

/// The link targets in a Markdown file, with the line each link starts on: inline links and
/// images `[text](target "title")`, whose destination may follow a line break, and reference
/// definitions `[label]: target`, whose destination may be on the next line. Fenced code is
/// skipped.
fn link_targets(text: &str) -> Vec<(usize, String)> {
    let text = without_fences(text);
    let reference = Regex::new(r"(?m)^ {0,3}\[[^\]]+\]:").unwrap();
    let line_of = |at: usize| text[..at].matches('\n').count() + 1;
    let mut found: Vec<(usize, usize, String)> = Vec::new();
    for (at, _) in text.match_indices("](") {
        if let Some(target) = destination(&text[at + 2..]) {
            found.push((at, line_of(at), target));
        }
    }
    for definition in reference.find_iter(&text) {
        if let Some(target) = destination(&text[definition.end()..]) {
            found.push((definition.start(), line_of(definition.start()), target));
        }
    }
    found.sort();
    found
        .into_iter()
        .map(|(_, line, target)| (line, target))
        .collect()
}

#[test]
fn link_targets_cover_inline_and_reference_links() {
    let targets = |text: &str| -> Vec<String> {
        link_targets(text)
            .into_iter()
            .map(|(_, target)| target)
            .collect()
    };
    assert_eq!(
        targets("see [a](docs/a.md#x) and [b](b.md)"),
        ["docs/a.md#x", "b.md"]
    );
    assert_eq!(targets("[guide]: docs/guide.md"), ["docs/guide.md"]);
    assert_eq!(targets("  [guide]: <docs/guide.md>"), ["docs/guide.md"]);
    assert_eq!(targets("[guide]:  ../x.md \"Title\""), ["../x.md"]);
    assert_eq!(
        targets("[install](missing.md \"Install Vorda\") and [b]( b.md 'B' )"),
        ["missing.md", "b.md"]
    );
    assert_eq!(targets("![logo](<img/logo.svg> (Logo))"), ["img/logo.svg"]);
    assert_eq!(targets("[w](a_(b).md) [e](x\\).md)"), ["a_(b).md", "x).md"]);
    assert!(targets("text with [brackets] only").is_empty());
    assert!(targets("    [indented]: code.md").is_empty());
    // A destination, title and closing parenthesis may each sit on their own line.
    assert_eq!(
        link_targets("intro\n[guide](\nval2-missing.md\n\"Install\"\n)\n"),
        [(2, "val2-missing.md".to_string())]
    );
    assert_eq!(targets("[multi\nline text](c.md)"), ["c.md"]);
    assert_eq!(
        targets("[guide]:\n  docs/guide.md \"T\""),
        ["docs/guide.md"]
    );
    // Two line breaks end a link, and `]` then `(` on the next line is no link.
    assert!(targets("[a](\n\nb.md)").is_empty());
    assert!(targets("[a]\n(b.md)").is_empty());
    assert!(targets("```\n[a](in-code.md)\n```\n~~~md\n[b](c.md)\n~~~\n").is_empty());
    assert_eq!(targets("````\n```\n[a](x.md)\n````\n[b](y.md)"), ["y.md"]);
}

/// The anchors a Markdown file defines: GitHub's heading slugs (lower case, punctuation dropped,
/// spaces to hyphens, `-1`, `-2` for repeats) and explicit `id`/`name` attributes.
fn anchors(text: &str) -> BTreeSet<String> {
    let heading = Regex::new(r"^ {0,3}#{1,6}\s+(.*?)\s*#*\s*$").unwrap();
    let explicit = Regex::new(r#"\b(?:id|name)="([^"]+)""#).unwrap();
    let mut found = BTreeSet::new();
    let mut fenced = false;
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
        }
        if fenced {
            continue;
        }
        for id in explicit.captures_iter(line) {
            found.insert(id[1].to_string());
        }
        if let Some(title) = heading.captures(line) {
            let slug: String = title[1]
                .to_lowercase()
                .chars()
                .filter(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | ' '))
                .map(|c| if c == ' ' { '-' } else { c })
                .collect();
            let mut unique = slug.clone();
            let mut n = 0;
            while found.contains(&unique) {
                n += 1;
                unique = format!("{slug}-{n}");
            }
            found.insert(unique);
        }
    }
    found
}

#[test]
fn anchors_follow_github_heading_slugs() {
    let found = anchors("# Get started\n## Who may send and who may read\n## `vorda link`\n## FAQ\n## FAQ\n```\n# not a heading\n```\n<a id=\"custom\"></a>\n");
    for slug in [
        "get-started",
        "who-may-send-and-who-may-read",
        "vorda-link",
        "faq",
        "faq-1",
        "custom",
    ] {
        assert!(found.contains(slug), "{slug}: {found:?}");
    }
    assert!(!found.contains("not-a-heading"), "{found:?}");
}

/// Every relative link in the repository's tracked Markdown resolves, including the heading a
/// `#fragment` names, so deleting or renaming a doc or a section never leaves a kept page
/// pointing readers at nothing.
#[test]
fn markdown_links_point_to_files_that_exist() {
    let root = repo();
    let scheme = Regex::new(r"^[a-z][a-z0-9+.-]*:").unwrap();
    let mut dead = BTreeSet::new();
    for file in markdown_files(&root) {
        let dir = file.parent().unwrap();
        for (line, found) in link_targets(&fs::read_to_string(&file).unwrap()) {
            let target = found.split(['#', '?']).next().unwrap_or_default();
            let fragment = found.split_once('#').map(|(_, f)| f);
            let elsewhere = scheme.is_match(target) || target.starts_with('/');
            let path = if target.is_empty() {
                file.clone()
            } else {
                dir.join(target)
            };
            let shown = file.strip_prefix(&root).unwrap_or(&file);
            if elsewhere {
                continue;
            }
            if !path.exists() {
                dead.insert(format!("{}:{} -> {target}", shown.display(), line));
            } else if let Some(fragment) =
                fragment.filter(|_| path.extension().is_some_and(|ext| ext == "md"))
            {
                if !anchors(&fs::read_to_string(&path).unwrap()).contains(fragment) {
                    dead.insert(format!("{}:{} -> {found}", shown.display(), line));
                }
            }
        }
    }
    assert!(
        dead.is_empty(),
        "Markdown links to missing files: {dead:#?}"
    );
}

/// The `Make a project vorda cannot read` fixture in `action-selftest.yml` must actually make
/// `vorda action-scan` fail closed (`exit 2`, `status=unknown`, `coverage=partial`, SARIF written),
/// so adding parser support for a format (such as Maven `pom.xml`) cannot silently break the
/// post-publish Action self-test.
#[cfg(unix)]
#[test]
fn action_selftest_unreadable_fixture_produces_unknown_failure() {
    let workflow =
        fs::read_to_string(repo().join(".github/workflows/action-selftest.yml")).unwrap();
    let mut lines = workflow.lines();
    assert!(
        lines.any(|l| l.trim() == "- name: Make a project vorda cannot read"),
        "missing step in action-selftest.yml"
    );
    assert!(
        lines.any(|l| l.trim() == "run: |"),
        "missing run block for unreadable fixture step"
    );
    let mut script = String::new();
    for line in lines {
        if let Some(body) = line.strip_prefix("          ") {
            script.push_str(body);
            script.push('\n');
        } else if line.trim().is_empty() {
            script.push('\n');
        } else {
            break;
        }
    }
    assert!(!script.trim().is_empty(), "empty fixture setup script");

    let tmp = tempfile::tempdir().unwrap();
    let setup = Command::new("bash")
        .args(["-euo", "pipefail", "-c", &script])
        .env("RUNNER_TEMP", tmp.path())
        .output()
        .unwrap();
    assert!(
        setup.status.success(),
        "fixture setup script failed: {}",
        String::from_utf8_lossy(&setup.stderr)
    );

    let unreadable = tmp.path().join("unreadable");
    let sarif = tmp.path().join("unknown.sarif");
    let gh_output = tmp.path().join("github-output");
    fs::write(&gh_output, "").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .arg("action-scan")
        .env("VORDA_PATH", &unreadable)
        .env("VORDA_SARIF", &sarif)
        .env("GITHUB_OUTPUT", &gh_output)
        .env("VORDA_FAIL", "true")
        .env("VORDA_ADVISORY_INPUT", "online")
        .env("HTTPS_PROXY", "http://localhost:9")
        .env("HTTP_PROXY", "http://localhost:9")
        .env("NO_PROXY", "")
        .env("TMPDIR", tmp.path())
        .output()
        .unwrap();

    let outputs = fs::read_to_string(&gh_output).unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(2),
        "action-selftest unreadable fixture must exit 2 (unknown), got {:?}\noutputs:\n{outputs}\nstderr:\n{stderr}",
        output.status.code()
    );
    assert!(
        outputs.lines().any(|l| l == "status=unknown"),
        "expected status=unknown in GITHUB_OUTPUT:\n{outputs}"
    );
    assert!(
        outputs.lines().any(|l| l == "coverage=partial"),
        "expected coverage=partial in GITHUB_OUTPUT:\n{outputs}"
    );
    assert!(
        stderr.contains("\"source\":\"inventory\""),
        "expected inventory error, not a network failure:\n{stderr}"
    );
    let sarif_json: serde_json::Value = serde_json::from_slice(&fs::read(&sarif).unwrap()).unwrap();
    assert_eq!(sarif_json["runs"][0]["results"], serde_json::json!([]));
}

/// Regression test for RUSTSEC-2026-0649, RUSTSEC-2026-0650, and RUSTSEC-2026-0659:
/// `serde_json` must reject forged `RawValue` content from a `Map`, enforce the recursion limit
/// on nested `RawValue` payloads, and return valid UTF-8 errors on non-ASCII `bool` map keys.
#[test]
fn serde_json_rejects_raw_value_and_bool_key_advisory_inputs() {
    use serde::Deserialize;
    use serde_json::{value::RawValue, Map, Value};
    use std::collections::HashMap;

    // RUSTSEC-2026-0649: deserializing RawValue from Map must validate the JSON payload.
    let map: Map<String, Value> =
        serde_json::from_str(r#"{"$serde_json::private::RawValue":"1,\"role\":\"admin\""}"#)
            .unwrap();
    let forged: Result<Box<RawValue>, _> = Deserialize::deserialize(&map);
    assert!(
        forged.is_err(),
        "RUSTSEC-2026-0649: invalid RawValue from Map must be rejected"
    );

    // RUSTSEC-2026-0650: nested RawValue strings must not bypass serde_json's 128-level limit.
    let mut nested = "1".to_string();
    for _ in 0..2 {
        let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
    }
    let deep: Result<Value, _> = serde_json::from_str(&nested);
    assert!(
        deep.is_err(),
        "RUSTSEC-2026-0650: nested RawValue bypassing depth limit must be rejected"
    );

    // RUSTSEC-2026-0659: non-ASCII object key for a bool map key must return valid UTF-8 error.
    let err = serde_json::from_str::<HashMap<bool, i32>>("{\"éx\":1}")
        .unwrap_err()
        .to_string();
    assert!(
        std::str::from_utf8(err.as_bytes()).is_ok(),
        "RUSTSEC-2026-0659: error text must be valid UTF-8: {:?}",
        err.as_bytes()
    );
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}

fn lockfile_registry_packages(lock_text: &str) -> Vec<(String, String)> {
    let entry = Regex::new(
        r#"(?m)^\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"\nsource = "registry\+"#,
    )
    .unwrap();
    entry
        .captures_iter(lock_text)
        .map(|c| (c[1].to_string(), c[2].to_string()))
        .collect()
}

/// Both `THIRD_PARTY_NOTICES.md` and `THIRD_PARTY_LICENSES.txt` stay in sync with `rust/Cargo.lock`,
/// `rust/ci/controller/sources.sha256` matches every controller source file, and neither lockfile
/// pins a `serde_json` release affected by RUSTSEC-2026-0649/0650/0659 (< 1.0.157).
#[test]
fn third_party_notices_and_controller_hashes_match_lockfiles() {
    let root = repo();
    let rust_lock_bytes = fs::read(root.join("rust/Cargo.lock")).unwrap();
    let rust_lock_sha = sha256_hex(&rust_lock_bytes);
    let expected_header = format!("Cargo.lock SHA-256: `{rust_lock_sha}`");
    let rust_lock_text = String::from_utf8(rust_lock_bytes).unwrap();
    let packages = lockfile_registry_packages(&rust_lock_text);
    assert!(!packages.is_empty());

    for rel in [
        "rust/THIRD_PARTY_NOTICES.md",
        "rust/THIRD_PARTY_LICENSES.txt",
    ] {
        let text = fs::read_to_string(root.join(rel)).unwrap();
        assert!(
            text.contains(&expected_header),
            "{rel} does not record current rust/Cargo.lock SHA-256 ({rust_lock_sha})"
        );
        let missing: Vec<String> = packages
            .iter()
            .filter(|(name, version)| !text.contains(&format!("| {name} {version} |")))
            .map(|(name, version)| format!("{name} {version}"))
            .collect();
        assert!(
            missing.is_empty(),
            "{rel} is missing lockfile entries: {missing:?}"
        );
    }

    let sources = fs::read_to_string(root.join("rust/ci/controller/sources.sha256")).unwrap();
    let mut checked = 0;
    for line in sources.lines().filter(|l| !l.trim().is_empty()) {
        let (want, rel) = line
            .split_once("  ")
            .unwrap_or_else(|| panic!("bad sources.sha256 line: {line}"));
        let got = sha256_hex(&fs::read(root.join(rel)).unwrap());
        assert_eq!(
            got, want,
            "rust/ci/controller/sources.sha256 mismatch for {rel}"
        );
        checked += 1;
    }
    assert_eq!(checked, 3, "expected 3 controller source entries");

    let parse_semver = |v: &str| -> (u64, u64, u64) {
        let mut parts = v.split('.').map(|n| n.parse::<u64>().unwrap());
        (
            parts.next().unwrap(),
            parts.next().unwrap(),
            parts.next().unwrap(),
        )
    };
    for lock_rel in ["rust/Cargo.lock", "rust/ci/controller/Cargo.lock"] {
        let text = fs::read_to_string(root.join(lock_rel)).unwrap();
        let versions: Vec<String> = lockfile_registry_packages(&text)
            .into_iter()
            .filter(|(name, _)| name == "serde_json")
            .map(|(_, v)| v)
            .collect();
        assert!(!versions.is_empty(), "{lock_rel} missing serde_json");
        for v in versions {
            assert!(
                parse_semver(&v) >= (1, 0, 157),
                "{lock_rel} pins vulnerable serde_json {v} (< 1.0.157)"
            );
        }
    }
}

/// Crate, lockfile, and Claude Code plugin manifests stay on the same release version.
#[test]
fn release_versions_stay_in_sync() {
    let root = repo();
    let expected = env!("CARGO_PKG_VERSION");

    let cargo_toml = fs::read_to_string(root.join("rust/Cargo.toml")).unwrap();
    let pkg_version = Regex::new(r#"(?ms)^\[package\]\n.*?^version = "([^"]+)""#)
        .unwrap()
        .captures(&cargo_toml)
        .expect("rust/Cargo.toml [package].version")[1]
        .to_string();
    assert_eq!(pkg_version, expected);

    let cargo_lock = fs::read_to_string(root.join("rust/Cargo.lock")).unwrap();
    let lock_version = Regex::new(r#"(?m)^\[\[package\]\]\nname = "vorda"\nversion = "([^"]+)""#)
        .unwrap()
        .captures(&cargo_lock)
        .expect("rust/Cargo.lock vorda version")[1]
        .to_string();
    assert_eq!(lock_version, expected);

    let plugin: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(root.join("plugin/.claude-plugin/plugin.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        plugin["version"].as_str(),
        Some(expected),
        "plugin/.claude-plugin/plugin.json version drifted from Cargo.toml ({expected})"
    );
}

/// Public site assets carry no internal screen layout codes and no stale browser-unknown claim.
#[test]
fn site_has_no_internal_layout_codes_or_stale_browser_claim() {
    let root = repo();
    let css = fs::read_to_string(root.join("docs/site.css")).unwrap();
    for code in ["(S1)", "(E5)", "(D9)"] {
        assert!(
            !css.contains(code),
            "docs/site.css still contains internal screen code {code}"
        );
    }
    let index = fs::read_to_string(root.join("docs/index.html")).unwrap();
    assert!(
        !index.contains("browsers still report unknown"),
        "docs/index.html still claims browsers report unknown"
    );
}

/// `docs/reference.md` partial-mirror table lists every offline OSV ecosystem and EPSS floor.
#[test]
fn docs_reference_lists_every_offline_db_floor() {
    let reference = fs::read_to_string(repo().join("docs/reference.md")).unwrap();
    for row in [
        "| npm | 115,000 |",
        "| PyPI | 13,000 |",
        "| crates.io | 1,500 |",
        "| Go | 4,800 |",
        "| RubyGems | 2,700 |",
        "| Packagist | 3,700 |",
        "| NuGet | 1,000 |",
        "| Maven | 3,600 |",
        "| GitHub Actions | 30 |",
        "| EPSS | 200,000 |",
    ] {
        assert!(
            reference.contains(row),
            "docs/reference.md partial-mirror floor table is missing `{row}`"
        );
    }
}

/// `docs/cli.md` documents `PodSecurityPolicy` as a checked Kubernetes kind rather than not yet
/// available.
#[test]
fn docs_cli_iac_documents_pod_security_policy_as_checked() {
    let cli = fs::read_to_string(repo().join("docs/cli.md")).unwrap();
    let k8s_line = cli
        .lines()
        .find(|l| l.starts_with("- Kubernetes manifests:"))
        .expect("docs/cli.md missing `- Kubernetes manifests:` bullet");
    assert!(
        k8s_line.contains("`PodSecurityPolicy`"),
        "docs/cli.md Kubernetes manifests list does not include `PodSecurityPolicy`"
    );
    assert!(
        k8s_line.contains("`KubeletConfiguration`"),
        "docs/cli.md Kubernetes manifests list does not include `KubeletConfiguration`"
    );
    let unavailable = cli
        .lines()
        .find(|l| l.starts_with("- Kubernetes checks not yet available"))
        .expect("docs/cli.md missing `- Kubernetes checks not yet available` bullet");
    assert!(
        !unavailable.contains("PodSecurityPolicy"),
        "docs/cli.md still lists PodSecurityPolicy as not yet available: {unavailable}"
    );
}

/// `docs/reference.md` matches the `db update --delta` exit contract, the full `TEST_DATA`
/// likely-dev-only folder list, and the actual macOS/Windows release smoke coverage.
#[test]
fn docs_reference_matches_db_delta_test_data_and_platform_checks() {
    let reference = fs::read_to_string(repo().join("docs/reference.md")).unwrap();
    assert!(
        reference
            .contains("exiting 0 only when every line is `updated`, `applied`, or `unchanged`"),
        "docs/reference.md db update exit-code contract does not include `applied` and `unchanged`"
    );
    for outcome in [
        "| `updated` |",
        "| `applied` |",
        "| `unchanged` |",
        "| `applied-partial` |",
        "| `needs-full` |",
        "| `updated-stale` |",
        "| `updated-with-unreadable-records` |",
        "| `kept-previous` |",
        "| `unreadable` |",
    ] {
        assert!(
            reference.contains(outcome),
            "docs/reference.md db update outcomes table is missing `{outcome}`"
        );
    }
    assert!(
        !reference.contains("macOS support is untested"),
        "docs/reference.md still claims `macOS support is untested`"
    );
    assert!(
        reference.contains("codesign --verify")
            && reference.contains("full test suite on macOS, `launchd`"),
        "docs/reference.md platform verification statement drifted from release/CI coverage"
    );
    let dev_line = reference
        .lines()
        .find(|l| l.contains("Vorda does not claim reachability analysis:"))
        .expect("docs/reference.md missing reachability/likely-dev-only paragraph");
    let dev_sentence = dev_line
        .split("Vorda does not claim reachability analysis:")
        .nth(1)
        .and_then(|rest| rest.split("reachable-unknown.").next())
        .expect("docs/reference.md missing likely-dev-only sentence");
    for folder in [
        "`test`",
        "`tests`",
        "`testdata`",
        "`__tests__`",
        "`__fixtures__`",
        "`fixtures`",
        "`example`",
        "`examples`",
        "`benchmark`",
        "`benchmarks`",
    ] {
        assert!(
            dev_sentence.contains(folder),
            "docs/reference.md likely-dev-only folder list is missing {folder}: {dev_sentence}"
        );
    }
}

/// `CHANGELOG.md` stamps the current crate version with an ISO date rather than a placeholder.
#[test]
fn changelog_release_headings_have_dates_not_placeholders() {
    let changelog = fs::read_to_string(repo().join("CHANGELOG.md")).unwrap();
    let expected = env!("CARGO_PKG_VERSION");
    let heading_re = Regex::new(&format!(
        r"(?m)^## \[{}\] - \d{{4}}-\d{{2}}-\d{{2}}$",
        regex::escape(expected)
    ))
    .unwrap();
    assert!(
        heading_re.is_match(&changelog),
        "CHANGELOG.md missing dated `## [{expected}] - YYYY-MM-DD` release heading"
    );
    for line in changelog.lines().filter(|l| l.starts_with("## ")) {
        assert!(
            !line.contains("YYYY-MM-DD") && !line.contains("TBD"),
            "CHANGELOG.md heading still holds a placeholder date: {line}"
        );
    }
}
