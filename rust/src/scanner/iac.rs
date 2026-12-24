//! `vorda iac`: checks container and deploy files (Dockerfiles and Containerfiles for now) for
//! unsafe settings. Read-only and offline: it opens files for reading only, keeps no state and has
//! no network code. Tokens in printed paths, values and errors are redacted.

mod docker_rules;
mod dockerfile;
mod k8s;
mod shell;
mod terraform;

use super::{
    baseline, findings_cli, sarif,
    secrets::{link, open, plain, redact, redact_cut},
    yaml_tree,
};
use crate::{Error, Result};
use dockerfile::Budget;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
};

const HELP: &str = "Usage: vorda iac [PATH ...] [options]

Find unsafe settings in Dockerfiles, Containerfiles, Kubernetes manifests and
Terraform files: running as root, leaked secrets, host access, public access,
broad permissions and unpinned inputs. Read-only and offline. PATH defaults to
the current folder.

Options:
  --format FORMAT          Print text (default), json (the full result) or sarif
                           (a SARIF 2.1.0 log for code scanning)
  --json, --sarif          Same as --format json and --format sarif
  --baseline FILE          Accept the reviewed findings listed in FILE: they
                           still show, marked accepted, and do not count toward
                           the exit code
  --write-baseline FILE    Write current findings to FILE, keeping entries that
                           have a reason; add a reason to an entry to accept it

Examples:
  vorda iac                      Check the current folder
  vorda iac deploy/ Dockerfile   Check one folder and one file
  vorda iac --sarif > iac.sarif  Write a log for GitHub code scanning
  vorda iac --json               Full result with unchecked Terraform settings

Exit codes: 0 no findings in what was checked (or all accepted), 3 findings, 2
not a clean result (a file could not be checked, no supported file found, or a
baseline problem), 64 usage error.
Rules and details:
  https://github.com/Ken-Jee/vorda/blob/main/docs/cli.md#vorda-iac";

/// Largest file read; real Dockerfiles are a few kilobytes.
const MAX_FILE: u64 = 1 << 20;
/// Work allowed per file, shared by every rule (see `dockerfile::Budget`). Past this the file is
/// unknown, not checked.
const MAX_WORK: u64 = 32_000_000;
/// The work charged for each finding kept, which bounds the memory findings take.
const FINDING_WORK: u64 = 2_000;

/// Extensions that mark a Dockerfile-named file as a template or some other kind of file.
const NOT_DOCKERFILE: [&str; 18] = [
    "j2", "jinja", "jinja2", "tmpl", "tpl", "template", "erb", "in", "md", "txt", "orig", "bak",
    "rej", "swp", "sh", "py", "json", "yml",
];

/// What a file named like a Dockerfile is: `Some(true)` to check, `Some(false)` to list as
/// skipped (a template or another kind of file), `None` when the name is not a Dockerfile's.
fn dockerfile_name(path: &Path) -> Option<bool> {
    let name = path.file_name()?.to_str()?.to_ascii_lowercase();
    if name.ends_with(".dockerignore") {
        return None;
    }
    if name.ends_with(".dockerfile") || name.ends_with(".containerfile") {
        return Some(true);
    }
    let rest = name
        .strip_prefix("dockerfile")
        .or_else(|| name.strip_prefix("containerfile"))?;
    if rest.is_empty() {
        return Some(true);
    }
    let ext = rest.strip_prefix('.')?;
    let last = ext.rsplit('.').next().unwrap_or(ext);
    Some(!(NOT_DOCKERFILE.contains(&last) || last == "yaml"))
}

/// Whether a `Dockerfile.*` or `Containerfile.*` name has a suffix after the dot, so its content
/// decides whether it is a Dockerfile (`Dockerfile.java` is one; `dockerfile.rs` is source code).
fn suffixed(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
        .is_some_and(|n| n.starts_with("dockerfile.") || n.starts_with("containerfile."))
}

/// How much of a suffixed file is read to find its first instruction.
const SNIFF_BYTES: u64 = 64 * 1024;

/// Whether the first line that is not blank or a comment starts with `FROM` or `ARG`, as every
/// Dockerfile's does. A file that cannot be read (or is not a regular file) is checked, so the
/// error is reported.
fn starts_like_dockerfile(path: &Path) -> bool {
    let mut head = Vec::new();
    if open(path)
        .and_then(|f| f.take(SNIFF_BYTES).read_to_end(&mut head))
        .is_err()
    {
        return true;
    }
    let text = String::from_utf8_lossy(&head);
    text.trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .and_then(|l| l.split_whitespace().next())
        // `FROM\` continues on the next line (`` FROM` `` with `# escape=``).
        .map(|w| w.trim_end_matches(['\\', '`']))
        .is_some_and(|w| w.eq_ignore_ascii_case("FROM") || w.eq_ignore_ascii_case("ARG"))
}

/// Folders of other projects' files, skipped in folder scans.
pub(super) const VENDORED: [&str; 3] = ["node_modules", "vendor", ".terraform"];

/// `Dockerfile-dev` or `Containerfile_arm64`: probably a Dockerfile, but neither Trivy nor
/// Checkov reads the name, so it is listed rather than checked.
fn looks_like_dockerfile(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    ["dockerfile", "containerfile"]
        .iter()
        .filter_map(|p| name.strip_prefix(p))
        .any(|rest| rest.starts_with(['-', '_']) && rest.len() > 1)
}

const BOM: &str = "\u{feff}";

fn shown(path: &Path) -> String {
    redact(&path.display().to_string())
}

#[derive(Default)]
struct Report {
    findings: Vec<Value>,
    files: u64,
    unchecked: Vec<Value>,
    skipped: Vec<Value>,
    errors: Vec<Value>,
    /// Each checked manifest's path and NetworkPolicy data, compared once the walk ends.
    network: Vec<(String, k8s::Network)>,
    /// Terraform files found, with whether each was named as a PATH.
    terraform: Vec<(PathBuf, bool)>,
}

impl Report {
    fn error(&mut self, path: &str, error: &str) {
        self.errors
            .push(json!({"path": path, "error": redact(error)}));
    }

    fn skip(&mut self, path: &str, reason: &str) {
        self.skipped.push(json!({"path": path, "reason": reason}));
    }
}

/// The file's text, without the byte-order mark some Windows editors write first.
fn read(path: &Path, limit: u64) -> std::io::Result<String> {
    let mut data = Vec::new();
    open(path)?.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err(std::io::Error::other(format!(
            "larger than {limit} bytes (not read)"
        )));
    }
    if data.starts_with(BOM.as_bytes()) {
        data.drain(..BOM.len());
    }
    String::from_utf8(data).map_err(|_| std::io::Error::other("not valid UTF-8 text"))
}

/// A finding's baseline fingerprint: `sha256:` and 16 hex characters of its rule, the format,
/// its stage and instruction (object and container for a manifest), reported value and severity, then how many earlier findings in the file
/// share all of these. Lines are left out, so moving lines keeps it; a new value or severity gives
/// a new one. The path is compared beside it.
fn fingerprint(ordinals: &mut HashMap<String, u64>, path: &str, finding: &Value) -> String {
    // A manifest finding's object and container take the place of a stage and instruction.
    let either = |a: &str, b: &str| finding[a].as_str().or(finding[b].as_str()).unwrap_or("");
    let parts = [
        finding["rule"].as_str().unwrap_or(""),
        finding["format"].as_str().unwrap_or(""),
        either("stage", "object"),
        either("instruction", "container"),
        finding["value"].as_str().unwrap_or(""),
        finding["severity"].as_str().unwrap_or(""),
    ]
    .join("\0");
    let ordinal = ordinals.entry(format!("{path}\0{parts}")).or_default();
    *ordinal += 1;
    let mut hash = Sha256::new();
    hash.update(format!("vorda-iac-v1:{parts}\0{ordinal}"));
    let hex: String = hash.finalize()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256:{hex}")
}

pub(super) fn visit_docker_defaults(
    text: &str,
    mut visit: impl FnMut(&str, &str, (u64, u64)),
) -> std::result::Result<(), &'static str> {
    if !supports_docker_frontend(text) {
        return Err("configuration Dockerfile uses a custom frontend");
    }
    let budget = Budget::new(MAX_WORK);
    let file = dockerfile::parse(text, &budget)
        .map_err(|_| "configuration Dockerfile uses invalid or unsupported syntax")?;
    let lines: Vec<_> = text.lines().collect();
    for instruction in &file.instructions {
        if !matches!(instruction.keyword.as_str(), "ENV" | "ARG") {
            continue;
        }
        let start = (instruction.line - 1) as usize;
        let end = (instruction.end_line as usize).min(lines.len());
        for (name, value) in dockerfile::pairs(
            &instruction.keyword,
            &instruction.args,
            file.escape,
            &budget,
        ) {
            let Some(value) = value else { continue };
            let place = (start..end).find_map(|i| {
                let line = lines[i];
                budget.spend(line.len() as u64);
                if budget.spent() || line.trim_start().starts_with('#') {
                    return None;
                }
                line.match_indices(&name).find_map(|(at, matched)| {
                    let prev = line.as_bytes().get(at.wrapping_sub(1));
                    let tail = &line[at + matched.len()..];
                    (prev.is_none_or(u8::is_ascii_whitespace) && tail.starts_with(['=', ' ', '\t']))
                        .then_some((i as u64 + 1, at as u64 + 1))
                })
            });
            if budget.spent() {
                return Err("configuration Dockerfile exceeds the credential scan work limit");
            }
            visit(
                &name,
                value.trim_matches(['"', '\'']),
                place.unwrap_or((instruction.line, instruction.column)),
            );
        }
    }
    if budget.spent() {
        return Err("configuration Dockerfile exceeds the credential scan work limit");
    }
    Ok(())
}

fn supports_docker_frontend(text: &str) -> bool {
    dockerfile::syntax(text).is_none_or(|syntax| {
        let frontend = syntax
            .split(['@', ':'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        matches!(
            frontend.as_str(),
            "docker/dockerfile"
                | "docker.io/docker/dockerfile"
                | "docker.io/docker/dockerfile-upstream"
                | "docker/dockerfile-upstream"
        )
    })
}

fn check_dockerfile(path: &Path, report: &mut Report) {
    let name = shown(path);
    let text = match read(path, MAX_FILE) {
        Ok(text) => text,
        Err(error) => return report.error(&name, &error.to_string()),
    };
    if !supports_docker_frontend(&text) {
        return report.skip(
            &name,
            "uses a custom # syntax= frontend, so it may not be a Dockerfile; not checked",
        );
    }
    let budget = Budget::new(MAX_WORK);
    let file = match dockerfile::parse(&text, &budget) {
        Ok(file) => file,
        Err(error) => return report.error(&name, &redact_cut(&error, 200)),
    };
    let results = docker_rules::check(&file, &budget);
    budget.spend(FINDING_WORK * results.found.len() as u64);
    // Part of a file is not a result: call it unknown.
    if budget.spent() {
        return report.error(
            &name,
            "needs too much work to check (for example deeply nested variable substitutions or too many stages); not checked",
        );
    }
    // A global `ARG` before the first `FROM` belongs to no stage.
    let stage = |s: usize, at: usize| {
        let stage = &file.stages[s];
        if at < file.stages[0].from {
            return "global".to_string();
        }
        stage.name.clone().unwrap_or_else(|| s.to_string())
    };
    let mut ordinals = HashMap::new();
    let mut found = results.found;
    found.sort_by_key(|f| f.at);
    for found in found {
        let ins = &file.instructions[found.at];
        let mut finding = json!({
            "rule": found.rule,
            "format": "dockerfile",
            "severity": found.severity,
            "path": name,
            "line": ins.line,
            "end_line": ins.end_line,
            "column": ins.column,
            "stage": redact(&stage(found.stage, found.at)),
            "instruction": ins.keyword,
            "message": found.message,
        });
        if !found.value.is_empty() {
            finding[found.key] = json!(found.value);
        }
        finding["value"] = json!(found.id);
        finding["fingerprint"] = json!(fingerprint(&mut ordinals, &name, &finding));
        if let Some(map) = finding.as_object_mut() {
            map.remove("value");
        }
        report.findings.push(finding);
    }
    for unchecked in results.unchecked {
        let ins = &file.instructions[unchecked.at];
        report.unchecked.push(json!({
            "path": name,
            "line": ins.line,
            "instruction": ins.keyword,
            "value": unchecked.value,
            "reason": unchecked.reason,
        }));
    }
    report.files += 1;
}

/// Kubernetes manifests are YAML or JSON files.
fn manifest_name(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
        ["yaml", "yml", "json"]
            .iter()
            .any(|x| e.eq_ignore_ascii_case(x))
    })
}

/// Whether text has a line starting with an `apiVersion` and a line starting with a `kind` key
/// (after indentation, a `- ` or a quote), as a manifest does, or holds both as quoted JSON keys.
fn mentions_object(text: &str) -> bool {
    let text = text.strip_prefix(BOM).unwrap_or(text);
    let key = |name: &str| {
        text.lines().any(|line| {
            let line = line.trim_start().trim_start_matches(['-', ' ', '{', '"']);
            line.strip_prefix(name)
                .is_some_and(|rest| rest.trim_start_matches('"').trim_start().starts_with(':'))
        })
    };
    (key("apiVersion") && key("kind"))
        || (text.contains("\"apiVersion\"") && text.contains("\"kind\""))
}

/// A file anywhere under a Helm chart's `templates/` folder (the folder next to `Chart.yaml`).
fn chart_template(path: &Path) -> bool {
    path.ancestors().skip(1).any(|dir| {
        dir.file_name().is_some_and(|n| n == "templates")
            && dir
                .parent()
                .is_some_and(|chart| chart.join("Chart.yaml").is_file())
    })
}

/// Checks a YAML or JSON file as a Kubernetes manifest. In a folder walk, a file that is not one
/// is passed over without a note; a file named as a PATH that is not one is an error.
fn check_manifest(path: &Path, named: bool, report: &mut Report) {
    let name = shown(path);
    // Only the start is read first, so large data files that are not manifests cost little.
    let mut head = Vec::new();
    if let Err(error) = open(path).and_then(|f| f.take(SNIFF_BYTES).read_to_end(&mut head)) {
        return report.error(&name, &error.to_string());
    }
    if !named && !mentions_object(&String::from_utf8_lossy(&head)) {
        return;
    }
    let text = match read(path, MAX_FILE) {
        Ok(text) => text,
        // Large JSON in a walk is nearly always data (API schemas, dashboards), not a manifest.
        Err(_) if !named && big_json(path) => return report.skip(
            &name,
            "JSON file larger than 1 MiB; not checked (name it as a PATH to make this an error)",
        ),
        Err(error) => return report.error(&name, &error.to_string()),
    };
    if chart_template(path) && text.contains("{{") {
        return report.skip(
            &name,
            "Helm chart template; check the output of helm template instead",
        );
    }
    let (tree, roots) = match yaml_tree::parse_documents(&text) {
        Ok(parsed) => parsed,
        Err(_) if text.contains("{{") => return report.skip(
            &name,
            "holds {{ }} template text and is not valid YAML; check the rendered output instead",
        ),
        Err(error) if named || mentions_object(&text) => {
            return report.error(&name, &redact_cut(&error, 200))
        }
        Err(_) => return,
    };
    let checked = k8s::check(&tree, &roots);
    // A spent budget can hide later objects, so the file is unknown whatever was found.
    if tree.spent() {
        return report.error(
            &name,
            "needs too much work to check (for example YAML aliases reused many times); not checked",
        );
    }
    let found =
        match checked {
            k8s::Manifest::Yes(found, network, unchecked) => {
                report.network.push((name.clone(), network));
                for item in unchecked {
                    report.unchecked.push(json!({
                        "path": name,
                        "format": "kubernetes",
                        "line": item.line,
                        "object": item.object,
                        "container": item.container,
                        "reason": item.reason,
                    }));
                }
                found
            }
            k8s::Manifest::Unchecked if named => {
                return report.skip(
                    &name,
                    "holds no Kubernetes object of a kind vorda iac checks",
                )
            }
            k8s::Manifest::Kustomization if named => {
                return report.skip(
                    &name,
                    "Kustomize file; check the output of kustomize build instead",
                )
            }
            k8s::Manifest::No if named => return report.error(
                &name,
                "not a Kubernetes manifest or Dockerfile (no apiVersion and kind in any document)",
            ),
            _ => return,
        };
    let mut ordinals = HashMap::new();
    for found in found {
        push_found(report, &mut ordinals, &name, found);
    }
    report.files += 1;
}

/// Whether a file is a `.json` file over the size cap.
fn big_json(path: &Path) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        && fs::metadata(path).is_ok_and(|m| m.len() > MAX_FILE)
}

/// `network-policy`: each workload whose namespace has a NetworkPolicy somewhere in the scan
/// but none that selects its pods. A namespace with no policy at all is not reported, since
/// its policies may live outside the files scanned.
fn network_findings(report: &mut Report) {
    let network = std::mem::take(&mut report.network);
    let mut policies: HashMap<&str, Vec<_>> = HashMap::new();
    for (namespace, selector) in network.iter().flat_map(|(_, f)| &f.policies) {
        policies.entry(namespace).or_default().push(selector);
    }
    let mut ordinals = HashMap::new();
    for (path, file) in &network {
        for pods in &file.pods {
            let Some(selectors) = policies.get(pods.namespace.as_str()) else {
                continue;
            };
            if selectors.iter().any(|s| k8s::selects(s, &pods.labels)) {
                continue;
            }
            push_found(report, &mut ordinals, path, pods.found.clone());
        }
    }
}

/// Adds one manifest finding with its fingerprint.
fn push_found(
    report: &mut Report,
    ordinals: &mut HashMap<String, u64>,
    name: &str,
    found: k8s::Found,
) {
    {
        let mut finding = json!({
            "rule": found.rule,
            "format": "kubernetes",
            "severity": found.severity,
            "path": name,
            "line": found.line,
            "end_line": found.end_line,
            "column": found.column,
            "object": found.object,
            "message": found.message,
        });
        if let Some(container) = found.container {
            finding["container"] = json!(container);
        }
        if !found.key.is_empty() {
            finding[found.key] = json!(found.value);
        }
        finding["value"] = json!(found.id);
        finding["fingerprint"] = json!(fingerprint(ordinals, name, &finding));
        if let Some(map) = finding.as_object_mut() {
            map.remove("value");
        }
        report.findings.push(finding);
    }
}

/// Where a linked Dockerfile or manifest points, relative to the root, when the walk checks that
/// target: a Dockerfile-named or YAML/JSON regular file under the root that discovery includes.
fn checked_here(root: &Option<PathBuf>, link: &Path, kind: Kind) -> Option<PathBuf> {
    let target = fs::canonicalize(link).ok()?;
    let inside = target.strip_prefix(root.as_ref()?).ok()?;
    let excluded = terraform::hidden_configuration(inside)
        || inside.parent()?.components().any(|c| {
            let name = c.as_os_str();
            name == ".git" || VENDORED.iter().any(|v| name == *v)
        });
    let checked = match (kind, dockerfile_name(&target)) {
        (Kind::Manifest, None) => manifest_name(&target),
        (Kind::Dockerfile, named) => named == Some(true),
        _ => false,
    };
    (target.is_file() && !excluded && checked).then(|| inside.to_path_buf())
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Dockerfile,
    Manifest,
}

/// Whether a linked YAML or JSON file's target looks like a manifest (or cannot be read), so
/// leaving the link unfollowed would leave a manifest unchecked.
fn linked_manifest(link: &Path) -> bool {
    let mut head = Vec::new();
    // The resolved target goes through `open`, which never blocks on a FIFO or reads a device.
    let target = fs::canonicalize(link).and_then(|target| open(&target));
    match target.and_then(|f| f.take(SNIFF_BYTES).read_to_end(&mut head)) {
        Ok(_) => mentions_object(&String::from_utf8_lossy(&head)),
        Err(_) => true,
    }
}

/// Depth-first and in name order, without recursion so a deep tree cannot exhaust the stack.
fn walk(root: &Path, named: &HashSet<PathBuf>, report: &mut Report) {
    let real_root = fs::canonicalize(root).ok();
    let mut pending = vec![(
        root.to_path_buf(),
        fs::symlink_metadata(root).map(|m| m.file_type()),
    )];
    while let Some((path, kind)) = pending.pop() {
        match kind {
            _ if path != root
                && !kind.as_ref().is_ok_and(fs::FileType::is_dir)
                && terraform::hidden_configuration(&path) => {}
            // Never followed. `docker build -f` reads a linked Dockerfile, so one is never clean
            // unless its target is checked in this walk anyway.
            Ok(kind) if link(kind, &path) && terraform::configuration(&path) => {
                report.terraform.push((path, false));
            }
            Ok(kind) if link(kind, &path) => match dockerfile_name(&path) {
                Some(true) => match checked_here(&real_root, &path, Kind::Dockerfile) {
                    Some(target) => report.skip(
                        &shown(&path),
                        &format!("link to {}, checked there", shown(&root.join(target))),
                    ),
                    None => report.error(&shown(&path), "symbolic link (not followed)"),
                },
                _ if path.is_dir() => report.skip(&shown(&path), "linked folder (not followed)"),
                // kubectl apply -f reads a linked manifest too.
                None if manifest_name(&path) => {
                    match checked_here(&real_root, &path, Kind::Manifest) {
                        Some(target) => report.skip(
                            &shown(&path),
                            &format!("link to {}, checked there", shown(&root.join(target))),
                        ),
                        None if linked_manifest(&path) => {
                            report.error(&shown(&path), "symbolic link (not followed)")
                        }
                        None => {}
                    }
                }
                _ => {}
            },
            Ok(kind) if kind.is_dir() => {
                if path != root && path.file_name().is_some_and(|name| name == ".git") {
                    continue;
                }
                // Other projects' files the user cannot fix; checked when named as a PATH.
                if path != root
                    && path
                        .file_name()
                        .is_some_and(|n| VENDORED.iter().any(|v| n == *v))
                {
                    report.skip(
                        &shown(&path),
                        "vendored folder (pass it as a PATH to check it)",
                    );
                    continue;
                }
                match fs::read_dir(&path)
                    .and_then(|entries| entries.collect::<std::io::Result<Vec<_>>>())
                {
                    Ok(mut entries) => {
                        entries.sort_by_cached_key(fs::DirEntry::file_name);
                        pending.extend(entries.iter().rev().map(|e| (e.path(), e.file_type())));
                    }
                    Err(error) => report.error(&shown(&path), &error.to_string()),
                }
            }
            // A file also named as a PATH is checked as that PATH, once.
            Ok(_)
                if !named.is_empty()
                    && fs::canonicalize(&path).is_ok_and(|p| named.contains(&p)) => {}
            Ok(_) if terraform::configuration(&path) => report.terraform.push((path, false)),
            Ok(_) if looks_like_dockerfile(&path) => report.skip(
                &shown(&path),
                "looks like a Dockerfile (pass it as a PATH to check it)",
            ),
            Ok(_) => match dockerfile_name(&path) {
                Some(true) if suffixed(&path) && !starts_like_dockerfile(&path) => report.skip(
                    &shown(&path),
                    "named like a Dockerfile but does not start with FROM or ARG",
                ),
                Some(true) => check_dockerfile(&path, report),
                Some(false) => report.skip(
                    &shown(&path),
                    "named like a Dockerfile but has a template or other file extension",
                ),
                None if manifest_name(&path) => check_manifest(&path, false, report),
                None => {}
            },
            Err(error) => report.error(&shown(&path), &error.to_string()),
        }
    }
}

/// Checks each root (a folder, or one file read as a Dockerfile) and returns the result object.
pub fn scan(roots: &[PathBuf]) -> Result<Value> {
    for root in roots {
        let problem = match fs::symlink_metadata(root) {
            Ok(meta) if link(meta.file_type(), root) => "symbolic link".to_string(),
            Ok(meta) if meta.is_dir() || meta.is_file() => continue,
            Ok(_) => "not a regular file or folder".to_string(),
            Err(e) if e.kind() == ErrorKind::NotFound => "file or folder not found".to_string(),
            Err(e) => redact(&e.to_string()),
        };
        return Err(Error::new(format!(
            "{}: {problem}; nothing was checked",
            plain(&shown(root))
        )));
    }
    // A folder inside another named folder is checked once, as part of the outer one (or the
    // first given when they are the same). A named file is always checked, once.
    let real: Vec<_> = roots.iter().map(|r| fs::canonicalize(r).ok()).collect();
    let named: HashSet<PathBuf> = roots
        .iter()
        .zip(&real)
        .filter(|(root, _)| root.is_file())
        .filter_map(|(_, real)| real.clone())
        .collect();
    let inner = |i: usize| {
        let file = roots[i].is_file();
        real.iter()
            .enumerate()
            .any(|(j, outer)| match (&real[i], outer) {
                (Some(path), Some(outer)) if path == outer => j < i,
                (Some(path), Some(outer)) => !file && path.starts_with(outer),
                _ => false,
            })
    };
    let mut report = Report::default();
    for (i, root) in roots.iter().enumerate() {
        if inner(i) {
            continue;
        }
        if root.is_file() && terraform::configuration(root) {
            report.terraform.push((root.clone(), true));
        } else if root.is_file() && manifest_name(root) && dockerfile_name(root).is_none() {
            check_manifest(root, true, &mut report);
        } else if root.is_file() {
            check_dockerfile(root, &mut report);
        } else {
            walk(root, &named, &mut report);
        }
    }
    network_findings(&mut report);
    terraform::scan(&mut report);
    let mut result = json!({
        "findings": report.findings,
        "files_scanned": report.files,
        "unchecked": report.unchecked,
        "skipped": report.skipped,
        "errors": report.errors,
    });
    result["status"] = json!(status(&result));
    Ok(result)
}

/// Findings win over unread files; a finding a baseline accepts does not count.
fn status(result: &Value) -> &'static str {
    let list = |key: &str| {
        result[key]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
    };
    if list("findings").iter().any(|f| f["accepted"] != true) {
        "issues-found"
    } else if !list("errors").is_empty()
        || list("unchecked")
            .iter()
            .any(|note| note["format"] == "kubernetes")
        || result["files_scanned"].as_u64() == Some(0)
    {
        "unknown"
    } else if list("unchecked").iter().any(terraform::unchecked_row) {
        "incomplete"
    } else {
        "no-issues-found"
    }
}

const BASELINE: baseline::Kind = baseline::Kind {
    schema: "vorda-iac-baseline/v1",
    name: "iac",
    status,
};

/// The text output; with `terminal` (`Some(color)`) the version for a person: findings by
/// file and line, each led by its severity, counted as findings by severity.
fn text(result: &Value, terminal: Option<bool>) -> String {
    let list = |key: &str| result[key].as_array().cloned().unwrap_or_default();
    let mut out = String::new();
    let mut accepted = 0;
    let mut findings = list("findings");
    if terminal.is_some() {
        findings_cli::by_place(&mut findings);
    }
    for finding in &findings {
        let mark = if finding["accepted"] == true {
            accepted += 1;
            " (accepted)"
        } else {
            ""
        };
        let place = match (finding["object"].as_str(), finding["container"].as_str()) {
            (Some(object), Some(container)) => format!("{object}, container {container}"),
            (Some(object), None) => object.to_string(),
            _ => format!("stage {}", finding["stage"].as_str().unwrap_or("")),
        };
        out.push_str(&format!(
            "{}{}:{}:{}: {}: {} ({}){mark}\n",
            terminal.map_or(String::new(), |color| findings_cli::tag(finding, color)),
            plain(finding["path"].as_str().unwrap_or("")),
            finding["line"],
            finding["column"],
            finding["rule"].as_str().unwrap_or(""),
            plain(finding["message"].as_str().unwrap_or("")),
            plain(&place),
        ));
    }
    let files = match result["files_scanned"].as_u64().unwrap_or(0) {
        1 => "1 file".to_string(),
        n => format!("{n} files"),
    };
    let unread = match list("errors").len() {
        1 => "1 file or folder".to_string(),
        n => format!("{n} files or folders"),
    };
    let open: Vec<&Value> = findings.iter().filter(|f| f["accepted"] != true).collect();
    let none = match terminal {
        Some(_) => "no findings",
        None => "no issues found",
    };
    // An incomplete result never reads as clean.
    let unread_files = terraform::unread_files(result);
    let summary = match (open.len(), list("errors").len()) {
        (0, 0) if result["files_scanned"].as_u64() == Some(0) && !unread_files.is_empty() => {
            "Not a clean result (exit 2): no files could be checked".to_string()
        }
        (0, 0) if result["files_scanned"].as_u64() == Some(0) => {
            "Not a clean result (exit 2): no Dockerfiles, Containerfiles, Kubernetes manifests or Terraform files found".to_string()
        }
        (0, 0) if result["status"] == "unknown" => format!("Scan incomplete (exit 2) in {files}"),
        (0, 0) if result["status"] == "incomplete" => {
            format!("Terraform coverage incomplete in {files}")
        }
        (0, 0) if terminal.is_some() => format!("No findings in {files}"),
        (0, 0) => format!("No issues found in {files}"),
        (0, _) => format!("Not a clean result (exit 2): {none} in {files}, but {unread} could not be checked (listed below)"),
        (_, _) if terminal.is_some() => format!("{} in {files}", findings_cli::counted(&open)),
        (1, _) => format!("1 issue found in {files}"),
        (n, _) => format!("{n} issues found in {files}"),
    };
    let summary = match accepted {
        0 => summary,
        1 => format!("{summary}; 1 more accepted by the baseline"),
        n => format!("{summary}; {n} more accepted by the baseline"),
    };
    out.push_str(&match list("unchecked").len() {
        0 => format!("{summary}.\n"),
        1 => format!("{summary}; 1 setting could not be checked (see --json).\n"),
        n => format!("{summary}; {n} settings could not be checked (see --json).\n"),
    });
    for file in unread_files {
        out.push_str(&format!("Not checked {}\n", plain(&file)));
    }
    out
}

/// `vorda iac [PATH ...] [--json | --sarif] [--baseline FILE | --write-baseline FILE]`: returns
/// the exit code.
pub fn command(args: &[String]) -> Result<i32> {
    findings_cli::command(
        &findings_cli::Scanner {
            help: HELP,
            baseline: BASELINE,
            scan,
            text,
            sarif: sarif_log,
        },
        args,
    )
}

/// Each rule with the one line SARIF shows for it.
const RULES: [(&str, &str); 47] = [
    (
        "apiserver-audit",
        "API server audit policy or output is missing",
    ),
    (
        "etcd-client-tls",
        "etcd client TLS is missing a TLS or authentication setting",
    ),
    (
        "etcd-peer-tls",
        "etcd peer TLS is missing a TLS or authentication setting",
    ),
    (
        "unencrypted-secrets",
        "API server configuration writes new Secrets without encryption",
    ),
    (
        "kubelet-anonymous-auth",
        "Kubelet allows anonymous authentication",
    ),
    (
        "kubelet-client-ca",
        "Kubelet configuration omits the client certificate authority",
    ),
    (
        "kubelet-kernel-defaults",
        "Kubelet does not verify kernel defaults",
    ),
    (
        "low-container-uid",
        "Container explicitly runs with a non-root UID below 10000",
    ),
    (
        "writable-system-mount",
        "Volume is mounted writable at a container system directory",
    ),
    ("root-user", "Container runs as root or sets no USER"),
    (
        "hardcoded-secret",
        "Hardcoded secret in a Dockerfile or Kubernetes manifest",
    ),
    (
        "remote-add",
        "ADD of a remote URL without --checksum or unpinned git repository",
    ),
    (
        "unpinned-image",
        "Container image not pinned by @sha256: digest",
    ),
    ("ssh-port", "SSH port 22 exposed"),
    (
        "pipe-to-shell",
        "Downloaded code is run without a checksum or signature check",
    ),
    (
        "verification-disabled",
        "TLS or signature checks are turned off",
    ),
    ("sudo", "sudo is used in a RUN command"),
    (
        "add-instead-of-copy",
        "ADD used for local non-archive files instead of COPY",
    ),
    ("privileged", "Container runs in privileged mode"),
    (
        "host-namespaces",
        "Pod shares host network, PID or IPC namespace",
    ),
    ("host-path", "Volume uses a path on the host"),
    (
        "privilege-escalation",
        "Container does not set allowPrivilegeEscalation to false",
    ),
    (
        "dangerous-capabilities",
        "Container adds Linux capabilities outside the baseline",
    ),
    (
        "capabilities-not-dropped",
        "Container does not drop ALL Linux capabilities",
    ),
    (
        "root-container",
        "Container runs as root or does not block root",
    ),
    (
        "resource-limits",
        "Container does not set memory or CPU limits",
    ),
    (
        "writable-root-fs",
        "Container does not set readOnlyRootFilesystem to true",
    ),
    (
        "seccomp",
        "Pod or container uses an Unconfined or missing seccomp profile",
    ),
    (
        "host-port",
        "Container binds a non-zero hostPort on the node",
    ),
    (
        "service-account-token",
        "Pod or service account permits automatic token mounting",
    ),
    ("rbac-wildcard", "Role rule uses * for verbs or resources"),
    ("rbac-secrets", "Role can get, list or watch Secrets"),
    (
        "rbac-escalation",
        "Role can escalate, bind, impersonate or change admission rules",
    ),
    (
        "rbac-exec",
        "Role can exec or attach to pods or reach nodes/proxy",
    ),
    (
        "rbac-workloads",
        "Role can create pods or workload controllers",
    ),
    (
        "privileged-binding",
        "Binding grants cluster-admin or binds a broad built-in subject",
    ),
    (
        "default-account-binding",
        "Role assigned to a default service account",
    ),
    (
        "external-load-balancer",
        "Service requests an external load balancer",
    ),
    ("service-external-ip", "Service sets externalIPs"),
    ("helm-tiller", "Manifest matches Helm 2's Tiller server"),
    ("node-port", "Service uses type NodePort"),
    (
        "default-namespace",
        "Object sets metadata.namespace to default",
    ),
    (
        "network-policy",
        "No NetworkPolicy selects the workload's pods",
    ),
    ("unsafe-sysctl", "Pod sets a sysctl outside the safe set"),
    ("proc-mount", "Container sets procMount to Unmasked"),
    ("apparmor", "Container runs with AppArmor set to Unconfined"),
    (
        "ingress-snippet",
        "Ingress uses an ingress-nginx snippet annotation",
    ),
];

/// The result as a SARIF 2.1.0 log (`--sarif`): high findings are errors, medium warnings and
/// low notes; files that could not be checked are error notifications.
fn sarif_log(result: &Value) -> Value {
    let rules: Vec<sarif::Rule> = RULES
        .iter()
        .copied()
        .chain(terraform::rule_catalogue())
        .chain(docker_rules::EXEC_FORM_RULES)
        .chain(k8s::PSP_RULES)
        .chain(docker_rules::PINNING_RULES)
        .map(|(id, description)| sarif::Rule { id, description })
        .collect();
    let text = |value: &Value, key: &str| value[key].as_str().unwrap_or("").to_string();
    let list = |key: &str| result[key].as_array().cloned().unwrap_or_default();
    let findings: Vec<sarif::Finding> = list("findings")
        .iter()
        .map(|finding| {
            let properties = [
                "severity",
                "stage",
                "instruction",
                "object",
                "container",
                "attribute",
            ]
            .into_iter()
            .filter(|key| !finding[key].is_null())
            .map(|key| (key.to_string(), finding[key].clone()))
            .collect();
            sarif::Finding {
                rule: text(finding, "rule"),
                level: match finding["severity"].as_str() {
                    Some("high") => sarif::Level::Error,
                    Some("medium") => sarif::Level::Warning,
                    _ => sarif::Level::Note,
                },
                message: text(finding, "message"),
                path: text(finding, "path"),
                line: finding["line"].as_u64(),
                end_line: finding["end_line"].as_u64(),
                column: finding["column"].as_u64(),
                fingerprint: Some(baseline::place(
                    "vorda-iac-place-v1:",
                    &text(finding, "fingerprint"),
                    &text(finding, "path"),
                )),
                accepted: (finding["accepted"] == true).then(|| text(finding, "reason")),
                properties,
            }
        })
        .collect();
    let mut problems: Vec<String> = list("errors")
        .iter()
        .map(|error| format!("{}: {}", text(error, "path"), text(error, "error")))
        .collect();
    problems.extend(
        list("unchecked")
            .iter()
            .filter(|note| note["format"] == "kubernetes")
            .map(|note| format!("{}: {}", text(note, "path"), text(note, "reason"))),
    );
    // An unknown result never reads as a successful run, even with nothing listed in errors.
    let mut unread = terraform::unread_files(result);
    if problems.is_empty() && result["status"] == "unknown" {
        problems.append(&mut unread);
    }
    if problems.is_empty() && result["status"] == "unknown" {
        problems.push(
            "no Dockerfiles, Containerfiles, Kubernetes manifests or Terraform files found".into(),
        );
    }
    let mut log = sarif::log(&rules, &findings, &problems);
    if let Some(notes) =
        log["runs"][0]["invocations"][0]["toolExecutionNotifications"].as_array_mut()
    {
        notes.extend(
            unread
                .iter()
                .map(|text| json!({"level": "note", "message": {"text": text}})),
        );
    }
    let unchecked = list("unchecked");
    let count = unchecked
        .iter()
        .filter(|row| terraform::unchecked_row(row))
        .count();
    if count > 0 {
        log["runs"][0]["invocations"][0]["properties"] = json!({"terraformUnchecked": count});
    }
    log
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dockerfile_names_follow_trivy_and_checkov_together() {
        for (name, want) in [
            ("Dockerfile", Some(true)),
            ("dockerfile", Some(true)),
            ("Containerfile", Some(true)),
            ("Dockerfile.prod.v2", Some(true)),
            ("api.Dockerfile", Some(true)),
            ("x.containerfile", Some(true)),
            ("Dockerfile.j2", Some(false)),
            ("Dockerfile.md", Some(false)),
            ("dockerfile_test.go", None),
            ("Dockerfile.dockerignore", None),
            ("Dockerfile-dev", None),
            ("Dockerfiles", None),
            ("README", None),
        ] {
            assert_eq!(dockerfile_name(Path::new(name)), want, "{name}");
        }
    }

    #[test]
    fn suffixed_names_are_checked_only_when_they_start_like_a_dockerfile() {
        let dir = tempfile::tempdir().unwrap();
        for (name, text, want) in [
            (
                "Dockerfile.java",
                "# e2e image\n\n  from eclipse-temurin:21\n",
                true,
            ),
            (
                "Dockerfile.go",
                "\u{feff}ARG GO=1.23\nFROM golang:${GO}\n",
                true,
            ),
            (
                "dockerfile.rs",
                "//! Reads Dockerfiles.\nconst A: &str = \"FROM x\";\n",
                false,
            ),
            ("Dockerfile.wrap", "FROM\\\n  alpine\n", true),
            ("Dockerfile.svg", "<svg>FROM</svg>\n", false),
            ("Dockerfile.conf", "# only comments\n", false),
            ("Dockerfile.sql", "", false),
        ] {
            let path = dir.path().join(name);
            fs::write(&path, text).unwrap();
            assert!(suffixed(&path), "{name}");
            assert_eq!(starts_like_dockerfile(&path), want, "{name}");
        }
        assert!(!suffixed(Path::new("Dockerfile")));
        assert!(!suffixed(Path::new("api.Dockerfile")));
        assert!(starts_like_dockerfile(&dir.path().join("missing")));
    }
}
