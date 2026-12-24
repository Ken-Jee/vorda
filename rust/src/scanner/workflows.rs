//! `vorda workflows`: checks GitHub Actions workflow and action files for unsafe settings. Read-only
//! and offline: it opens files for reading only, keeps no state and has no network code. Classic
//! GitHub tokens in printed paths, values and parser errors are redacted.

mod adhoc_packages;
mod archived;
mod artipacked;
mod cache_poisoning;
mod dependabot;
mod expr;
mod github_app;
mod github_env;
mod guards;
mod injection;
mod insecure_commands;
mod known_vulns;
mod misfeature;
mod npm_command;
mod obfuscation;
mod package_commands;
mod pre_commit;
mod ref_version_mismatch;
mod ref_version_mismatch_tags;
mod secrets_reach;
mod self_repository;
mod triggers;
mod trusted_publishing;
mod typosquat;
mod unpinned_tools;
mod unsafe_checkout;

use super::{
    baseline, findings_cli, sarif,
    secrets::{redact, redact_cut},
    yaml_tree::{leading_blank_lines, parse, Mark, Node, Tree, MAX_DEPTH},
};
use crate::{Error, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{ErrorKind, Read},
    path::{Component, Path, PathBuf},
};

const HELP: &str = "Usage: vorda workflows [PATH ...] [options]

Find unsafe GitHub Actions workflows and actions: unpinned actions and images,
risky triggers, broad token permissions, template injection, unsafe checkouts,
leaked or over-shared secrets, cache poisoning and more, plus look-alike or
archived hook repositories in .pre-commit-config.yaml. Read-only and offline.
PATH defaults to the current folder.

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
  vorda workflows          Check this repository's workflows and actions
  vorda workflows --sarif > workflows.sarif
                           Write a log for GitHub code scanning
  vorda workflows --write-baseline workflows-baseline.json
                           Record findings, then add a reason to accept each

Exit codes: 0 no findings (or all accepted), 3 findings, 2 not a clean result (a
file could not be checked, no workflow or action file found, or a baseline
problem), 64 usage error.
Rules and details:
  https://github.com/Ken-Jee/vorda/blob/main/docs/cli.md#vorda-workflows";

/// Largest workflow or action file read; GitHub's own limit is far below this.
const MAX_FILE: u64 = 1 << 20;
/// The work charged for each finding kept, which bounds the memory findings take.
const FINDING_WORK: u64 = 2_000;
/// The longest value copied into a finding.
const MAX_SHOWN: usize = 200;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Workflow,
    Action,
    /// A `.pre-commit-config.yaml`, whose hook repositories pre-commit clones and runs.
    PreCommit,
    /// A `.github/dependabot.yml` (or `.yaml`), which configures Dependabot package updates.
    Dependabot,
}

#[derive(Default)]
struct Report {
    findings: Vec<Value>,
    files: u64,
    unchecked: Vec<Value>,
    skipped: Vec<Value>,
    errors: Vec<Value>,
    /// How many findings so far share each fingerprint's parts and path.
    ordinals: HashMap<String, u64>,
    /// Legacy baseline fingerprints (`canonical -> legacy`) for renamed rules such as
    /// `dangerous-checkout` -> `unsafe-checkout`, so existing reviewed baselines keep matching.
    legacy_fingerprints: HashMap<String, String>,
    /// The offline GitHub Actions advisories, when the database can answer.
    advisories: Option<known_vulns::Advisories>,
    /// Commit pins found clear only by their version comment.
    unverified: Vec<Value>,
    /// The current file's `typosquat-uses` answer for each lower-case `owner/repo` checked.
    typosquats: HashMap<String, Option<(&'static str, &'static str)>>,
    /// The git repository root of the file being checked, which local `./` and `$/` uses start from.
    local_root: Option<PathBuf>,
    /// Canonical folders named by local `uses: ./…` or `$/…` in checked files.
    local_uses: HashSet<PathBuf>,
    /// Normalized lowercase repo-relative segments `(repo_root, segments)` named by local
    /// `uses: ./…` or `$/…`, so `.//`, Windows backslashes, lexical `../`, and case differences
    /// across OSes still match deferred actions on Linux.
    local_uses_rel: HashSet<(PathBuf, Vec<String>)>,
    /// Repositories where a checked file had a local `uses: ./…` or `$/…` that could not be
    /// resolved with certainty; every deferred action in those repositories is checked.
    local_uses_unresolved: HashSet<PathBuf>,
    /// True if a checked file with no known git root had a local `uses: ./…` or `$/…`; fail
    /// closed by checking every deferred action.
    local_uses_unresolved_any: bool,
    /// Action metadata files in test, example or benchmark folders, checked only when a checked
    /// file uses them.
    deferred: Vec<PathBuf>,
}

/// Where a value sits: the file, its job (workflows only), its 1-based step, and the place of
/// the alias it was reached through, which findings then point at.
#[derive(Clone, Copy)]
struct Place<'a> {
    path: &'a str,
    tree: &'a Tree,
    job: Option<&'a str>,
    step: Option<usize>,
    /// The step's `id:`, which keeps a baseline entry matching when steps are added above it.
    step_id: Option<&'a str>,
    alias: Option<Mark>,
}

impl Place<'_> {
    fn through(mut self, alias: Option<Mark>) -> Self {
        self.alias = self.alias.or(alias);
        self
    }
}

/// A value as a finding shows it: its first `MAX_SHOWN` characters, redacted. Alias reuse can
/// make a value huge, so this reads no more of it than it shows.
fn cut(value: &str) -> String {
    redact_cut(value, MAX_SHOWN)
}

fn shown(path: &Path) -> String {
    redact(&path.display().to_string())
}

fn is_full_sha(reference: &str) -> bool {
    reference.len() == 40 && reference.bytes().all(|b| b.is_ascii_hexdigit())
}

/// An image pinned by digest: `name@sha256:` and 64 hex characters.
fn has_digest(image: &str) -> bool {
    image.split_once("@sha256:").is_some_and(|(_, digest)| {
        digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

/// Reads a `uses:` scalar and trims surrounding whitespace so YAML block scalars (`uses: |`) and
/// accidental spaces parse the same way GitHub Actions does.
pub(super) fn uses_str(tree: &Tree, node: usize) -> Option<&str> {
    tree.str(node).map(str::trim)
}

/// The first `(key, value)` entry with key `name` in mapping `node`.
pub(super) fn map_entry(tree: &Tree, node: usize, name: &str) -> Option<(usize, usize)> {
    tree.map(node)?
        .iter()
        .find(|&&(k, _)| tree.str(k) == Some(name))
        .copied()
}

/// `(before, key, after)` when `value` holds exactly one expression and it is `matrix.KEY`.
fn matrix_ref(value: &str) -> Option<(&str, &str, &str)> {
    let (before, rest) = value.split_once("${{")?;
    let (inner, after) = rest.split_once("}}")?;
    if after.contains("${{") {
        return None;
    }
    let key = inner.trim().strip_prefix("matrix.")?;
    let plain = !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    plain.then_some((before, key, after))
}

/// Every literal value `matrix.KEY` takes in the job (its list and `include` entries); `None` when the matrix, its `include` or any of its values is not a literal.
fn matrix_values(tree: &Tree, job: usize, key: &str) -> Option<Vec<String>> {
    let matrix = tree.get(tree.get(job, "strategy")?, "matrix")?;
    tree.map(matrix)?;
    let mut values = Vec::new();
    let mut add = |node: usize| match tree.str(node) {
        Some(value) if !value.contains("${{") => {
            values.push(value.to_string());
            true
        }
        _ => false,
    };
    if let Some(list) = tree.get(matrix, key) {
        if tree.str(list).is_some() || !tree.seq(list).iter().all(|&v| add(v)) {
            return None;
        }
    }
    if let Some(include) = tree.get(matrix, "include") {
        if tree.str(include).is_some() {
            return None;
        }
        for &entry in tree.seq(include) {
            if tree.spent() {
                return None;
            }
            tree.map(entry)?;
            if let Some(value) = tree.get(entry, key) {
                if !add(value) {
                    return None;
                }
            }
        }
    }
    (!values.is_empty()).then_some(values)
}

impl Report {
    fn line(place: &Place, mark: Mark) -> Value {
        let (line, column) = place.alias.unwrap_or(mark);
        json!({"line": line, "column": column})
    }

    fn finding(&mut self, place: &Place, mark: Mark, fields: Value) {
        place.tree.spend(FINDING_WORK);
        if place.tree.spent() {
            return;
        }
        let at = Self::line(place, mark);
        let mut finding = json!({
            "rule": null,
            "severity": null,
            "path": place.path,
            "line": at["line"],
            "column": at["column"],
            "job": place.job.map(cut),
            "step": place.step,
        });
        for (key, value) in fields.as_object().into_iter().flatten() {
            finding[key] = value.clone();
        }
        finding["fingerprint"] = json!(self.fingerprint(place, &finding));
        self.findings.push(finding);
    }

    /// A finding's baseline fingerprint: `sha256:` and 16 hex characters of its rule, job, step
    /// `id:` (or none), the value it is about, its severity and (for template-injection) the
    /// source of the text (and for a workflow-level permission, the jobs that inherit it), then how many earlier findings in the file share all of these. Lines
    /// and step numbers are left out, so moving lines keeps it; a new value, a higher or lower
    /// severity (a removed guard, a new trigger) or a new source gives a new one, so a reviewed
    /// entry never accepts a finding that became more dangerous. The path is compared beside it.
    fn fingerprint(&mut self, place: &Place, finding: &Value) -> String {
        let value = [
            "input",
            "uses",
            "image",
            "checkout",
            "trigger",
            "package_digest",
            "permission",
            "expression",
            "write",
            "shell",
            "ecosystem",
        ]
        .iter()
        .find_map(|key| finding[key].as_str())
        .unwrap_or("");
        let mut parts = [
            finding["rule"].as_str().unwrap_or(""),
            place.job.unwrap_or(""),
            place.step_id.unwrap_or(""),
            value,
            finding["severity"].as_str().unwrap_or(""),
            finding["context"].as_str().unwrap_or(""),
        ]
        .join("\0");
        // A workflow-level scope's entry covers only the jobs that inherited it when reviewed.
        if finding["jobs"].is_array() {
            parts = format!("{parts}\0{}", finding["jobs"]);
        }
        // Each advisory on one ref is its own finding.
        if let Some(advisory) = finding["advisory"].as_str() {
            parts = format!("{parts}\0{advisory}");
        }
        // Each cooldown field on one Dependabot ecosystem is its own finding.
        if let Some(setting) = finding["setting"].as_str() {
            parts = format!("{parts}\0{setting}");
        }
        let ordinal = self
            .ordinals
            .entry(format!("{}\0{parts}", place.path))
            .or_default();
        *ordinal += 1;
        let hash_parts = |key: &str| {
            let mut hash = Sha256::new();
            hash.update(format!("vorda-workflow-v1:{key}\0{ordinal}"));
            let hex: String = hash.finalize()[..8]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            format!("sha256:{hex}")
        };
        let fp = hash_parts(&parts);
        if finding["rule"].as_str() == Some("unsafe-checkout") {
            let legacy_parts = format!(
                "dangerous-checkout{}",
                parts.strip_prefix("unsafe-checkout").unwrap_or(&parts)
            );
            self.legacy_fingerprints
                .insert(fp.clone(), hash_parts(&legacy_parts));
        }
        fp
    }

    fn error(&mut self, path: &str, error: &str) {
        self.errors
            .push(json!({"path": path, "error": redact(error)}));
    }

    /// A step or job `uses:` value: a remote action or reusable workflow must name a full commit
    /// SHA; a local `./` or self-repository `$/` one is the same commit as the workflow;
    /// `docker://` is an image.
    fn uses(
        &mut self,
        tree: &Tree,
        place: Place,
        uses_key: Option<usize>,
        node: usize,
        checkouts: Option<&self_repository::JobCheckouts>,
    ) {
        let (node, alias) = tree.resolve(node);
        let place = place.through(alias);
        let Some(uses) = uses_str(tree, node) else {
            return;
        };
        let mark = tree.mark(node);
        if uses.contains("${{") || (uses.starts_with("$/") && uses.contains('@')) {
            tree.spend(FINDING_WORK);
            if tree.spent() {
                return;
            }
        }
        if uses.contains("${{") {
            let (line, _) = place.alias.unwrap_or(mark);
            return self.error(
                place.path,
                &format!("line {line}: uses is set by an expression, which GitHub Actions does not allow"),
            );
        }
        if uses.starts_with("$/") && uses.contains('@') {
            let (line, _) = place.alias.unwrap_or(mark);
            return self.error(
                place.path,
                &format!("line {line}: $/ reference names a ref; remove the ref because $/ always runs the workflow's own commit"),
            );
        }
        if let Some(folder) = uses.strip_prefix("./").or_else(|| uses.strip_prefix("$/")) {
            self.record_local_use(folder);
            self.self_repository(&place, mark, uses, checkouts);
            return;
        }
        if let Some(image) = uses.strip_prefix("docker://") {
            return self.image(&place, mark, "unpinned-uses", "uses", uses, image);
        }
        let (target, reference) = match uses.split_once('@') {
            Some((target, reference)) => (target, Some(reference)),
            None => (uses, None),
        };
        self.archived(&place, mark, uses, target, "action or workflow");
        self.typosquat(&place, mark, uses, target);
        if let Some(r) = reference {
            self.obfuscated_reference(&place, node, uses, target);
            self.known_vulns(tree, &place, node, mark, uses);
            self.ref_version_mismatch(tree, &place, uses_key, node, mark, uses, target, r);
        }
        let ref_kind = match reference {
            Some(r) if is_full_sha(r) => return,
            None | Some("") => "none",
            Some(r) if r.len() >= 7 && r.len() < 40 && r.bytes().all(|b| b.is_ascii_hexdigit()) => {
                "short-sha"
            }
            Some(_) => "tag-or-branch",
        };
        let owner = target.split('/').next().unwrap_or("").to_ascii_lowercase();
        let first_party = owner == "actions" || owner == "github";
        let shown = cut(uses);
        let message = match ref_kind {
            "none" => format!("{shown} is missing a ref; pin it to a full 40-character commit SHA"),
            "short-sha" => format!(
                "{shown} uses a short SHA; pin it to the full 40-character commit SHA"
            ),
            _ => format!("{shown} uses a tag or branch that can be moved; pin it to a full 40-character commit SHA"),
        };
        self.finding(
            &place,
            mark,
            json!({
                "rule": "unpinned-uses",
                "severity": if first_party { "medium" } else { "high" },
                "uses": shown,
                "ref": reference.map(cut),
                "ref_kind": ref_kind,
                "owner": if first_party { "first-party" } else { "third-party" },
                "message": message,
            }),
        );
    }

    /// A container image must be pinned by digest: a tag can be pushed again.
    fn image(
        &mut self,
        place: &Place,
        mark: Mark,
        rule: &str,
        key: &str,
        value: &str,
        image: &str,
    ) {
        let image = image.strip_prefix("docker://").unwrap_or(image);
        if image.is_empty() || has_digest(image) {
            return;
        }
        let name = image.rsplit('/').next().unwrap_or(image);
        let tag = name.split_once(':').map(|(_, tag)| tag);
        let ref_kind = match tag {
            None | Some("") => "none",
            Some("latest") => "latest",
            Some(_) => "tag",
        };
        let shown = cut(image);
        let message = match ref_kind {
            "tag" => format!("image {shown} uses a tag that can be pushed again; pin it by digest (@sha256:...)"),
            _ => format!("image {shown} has no tag or uses latest, so it can change; pin it by digest (@sha256:...)"),
        };
        self.finding(
            place,
            mark,
            json!({
                "rule": rule,
                "severity": if ref_kind == "tag" { "medium" } else { "high" },
                key: cut(value),
                "ref": tag.map(cut),
                "ref_kind": ref_kind,
                "message": message,
            }),
        );
    }

    /// An image value that may hold an expression: one `${{ matrix.KEY }}` with literal values
    /// is checked for each value, at the image reference; anything else is listed as unchecked.
    fn job_image(&mut self, tree: &Tree, place: Place, job: usize, node: usize) {
        let (node, alias) = tree.resolve(node);
        let place = place.through(alias);
        let Some(value) = tree.str(node) else { return };
        let mark = tree.mark(node);
        if !value.contains("${{") {
            return self.image(&place, mark, "unpinned-images", "image", value, value);
        }
        let expanded = matrix_ref(value)
            .and_then(|(before, key, after)| Some((before, after, matrix_values(tree, job, key)?)));
        match expanded {
            Some((before, after, values)) => {
                for one in values {
                    if tree.spent() {
                        break;
                    }
                    // Each value's image is built and read whole, not only the value's own bytes.
                    tree.spend((before.len() + after.len()) as u64);
                    let image = format!("{before}{one}{after}");
                    self.image(&place, mark, "unpinned-images", "image", &image, &image);
                }
            }
            None if tree.spent() => {}
            None => {
                tree.spend(FINDING_WORK);
                let at = Self::line(&place, mark);
                self.unchecked.push(json!({
                    "path": place.path,
                    "line": at["line"],
                    "column": at["column"],
                    "job": place.job.map(cut),
                    "image": cut(value),
                    "reason": "set by an expression; cannot check offline",
                }));
            }
        }
    }

    fn steps(&mut self, tree: &Tree, place: Place, steps: usize, root: usize, action: bool) {
        let (steps, alias) = tree.resolve(steps);
        let place = place.through(alias);
        let mut checkouts = self_repository::JobCheckouts::default();
        for (i, &step) in tree.seq(steps).iter().enumerate() {
            if tree.spent() {
                return;
            }
            let (step, alias) = tree.resolve(step);
            if let Some((uses_key, uses)) = tree.map(step).and_then(|entries| {
                entries
                    .iter()
                    .find(|&&(k, _)| tree.str(k) == Some("uses"))
                    .copied()
            }) {
                let place = Place {
                    step: Some(i + 1),
                    step_id: tree.get(step, "id").and_then(|id| tree.str(id)),
                    ..place.through(alias)
                };
                self.uses(tree, place, Some(uses_key), uses, Some(&checkouts));
                checkouts.record_step(tree, step, uses);
                self.opaque_inputs(place, step);
                self.unpinned_tools(place, step, uses, root, action);
                self.github_app(place, step, uses);
            }
        }
    }

    fn workflow(&mut self, path: &str, tree: &Tree, root: usize) -> bool {
        // GitHub fails a workflow with no jobs, so `jobs: {}` is not a clean result either.
        let Some(jobs) = tree
            .get(root, "jobs")
            .and_then(|j| tree.map(j))
            .filter(|j| !j.is_empty())
        else {
            return false;
        };
        for &(id, job) in jobs {
            if tree.spent() {
                break;
            }
            let (job, alias) = tree.resolve(job);
            let (Some(id), Some(entries)) = (tree.str(id), tree.map(job)) else {
                continue;
            };
            let place = Place {
                path,
                tree,
                job: Some(id),
                step: None,
                step_id: None,
                alias,
            };
            for &(key, value) in entries {
                match tree.str(key) {
                    Some("uses") => self.uses(tree, place, Some(key), value, None),
                    Some("steps") => self.steps(tree, place, value, root, false),
                    Some("container") => {
                        let image = tree.get(value, "image").unwrap_or(value);
                        self.job_image(tree, place, job, image);
                    }
                    Some("services") => {
                        let (services, alias) = tree.resolve(value);
                        for &(_, service) in tree.map(services).unwrap_or_default() {
                            if tree.spent() {
                                break;
                            }
                            if let Some(image) = tree.get(service, "image") {
                                let (_, inner) = tree.resolve(service);
                                let place = place.through(alias).through(inner);
                                self.job_image(tree, place, job, image);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        self.triggers_and_permissions(path, tree, root);
        self.injections(path, tree, root, false);
        self.guards(path, tree, root, false);
        self.artifacts(tree, path, root, false);
        self.caches(tree, path, root);
        self.unsafe_checkouts(tree, path, root, false);
        self.secrets_reach(tree, path, root);
        self.insecure_commands(tree, path, root, false);
        self.misfeatures(tree, path, root, false);
        true
    }

    fn action(&mut self, path: &str, tree: &Tree, root: usize) -> bool {
        let Some(runs) = tree.get(root, "runs").filter(|r| tree.map(*r).is_some()) else {
            return false;
        };
        let place = Place {
            path,
            tree,
            job: None,
            step: None,
            step_id: None,
            alias: None,
        };
        if let Some(steps) = tree.get(runs, "steps") {
            self.steps(tree, place, steps, root, true);
        }
        self.injections(path, tree, root, true);
        self.guards(path, tree, root, true);
        self.artifacts(tree, path, root, true);
        self.unsafe_checkouts(tree, path, root, true);
        self.insecure_commands(tree, path, root, true);
        self.misfeatures(tree, path, root, true);
        // A Docker action's image; any other value is a Dockerfile in the action itself.
        if let Some(node) = tree.get(runs, "image") {
            if let Some(image) = tree.str(node).filter(|i| i.starts_with("docker://")) {
                self.image(
                    &place,
                    tree.mark(node),
                    "unpinned-images",
                    "image",
                    image,
                    image,
                );
            }
        }
        true
    }
}

fn read(path: &Path) -> std::io::Result<String> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    // Never block on a FIFO or follow a link swapped in after the walk looked.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut data = Vec::new();
    file.take(MAX_FILE + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_FILE {
        return Err(std::io::Error::other(format!(
            "larger than {MAX_FILE} bytes (not read)"
        )));
    }
    String::from_utf8(data).map_err(|_| std::io::Error::other("not valid UTF-8 text"))
}

fn check_file(path: &Path, kind: Kind, report: &mut Report) {
    report.local_root = git_root(path);
    let name = shown(path);
    let text = match read(path) {
        Ok(text) => text,
        Err(error) => return report.error(&name, &error.to_string()),
    };
    let checked = match parse(&text) {
        // pre-commit (PyYAML) and Dependabot configs may use merge keys; this check does not expand them.
        Err(error) if matches!(kind, Kind::PreCommit | Kind::Dependabot) => {
            let error = error.replace(
                "which GitHub Actions does not allow",
                "which this check does not expand",
            );
            return report.error(&name, &error);
        }
        Err(error) => return report.error(&name, &error),
        Ok(None) => false,
        Ok(Some((tree, root))) => {
            // Each file pays for its own look-alike checks, so its result never depends on others.
            report.typosquats.clear();
            let kept = (
                report.findings.len(),
                report.unchecked.len(),
                report.errors.len(),
                report.unverified.len(),
            );
            let checked = match kind {
                Kind::Workflow => report.workflow(&name, &tree, root),
                Kind::Action => report.action(&name, &tree, root),
                Kind::PreCommit => report.pre_commit(&name, &tree, root),
                Kind::Dependabot => report.dependabot(&name, &tree, root),
            };
            if checked
                && !matches!(kind, Kind::PreCommit | Kind::Dependabot)
                && !tree.spent()
                && package_commands::possible(&text)
            {
                report.package_audits(&tree, &name, root, kind == Kind::Action);
            }
            // Part of a file is not a result: drop what it found and call it unknown.
            if tree.spent() {
                report.findings.truncate(kept.0);
                report.unchecked.truncate(kept.1);
                report.errors.truncate(kept.2);
                report.unverified.truncate(kept.3);
                return report.error(&name, "needs too much work to check (for example YAML aliases that reuse large parts many times); not checked");
            }
            checked
        }
    };
    match (checked, kind) {
        (true, _) => report.files += 1,
        // GitHub fails a workflow without jobs, so it is never a clean result.
        (false, Kind::Workflow) => report.error(
            &name,
            "no jobs defined (missing or jobs: {}); not a valid workflow",
        ),
        // An action.yml may be some other tool's file.
        (false, Kind::Action) => report
            .skipped
            .push(json!({"path": name, "reason": "no runs section; not an action metadata file"})),
        // pre-commit refuses a config without a `repos:` list.
        (false, Kind::PreCommit) => {
            report.error(&name, "no repos list; not a valid pre-commit config")
        }
        // Dependabot refuses a config without an `updates:` list.
        (false, Kind::Dependabot) => {
            report.error(&name, "no updates list; not a valid Dependabot config")
        }
    }
}

fn file_name(path: Option<&Path>) -> Option<&str> {
    path?.file_name()?.to_str()
}

/// What GitHub reads: YAML files directly in `.github/workflows` (and org starter workflows in
/// `.github/workflow-templates`), and action metadata files anywhere. Folder names are matched
/// exactly, on the absolute path so `.` inside `.github/workflows` still counts. Also what
/// pre-commit reads: `.pre-commit-config.yaml` (the walk keeps only one at a repository root).
fn kind_of(path: &Path) -> Option<Kind> {
    let name = file_name(Some(path))?;
    if name == "action.yml" || name == "action.yaml" {
        return Some(Kind::Action);
    }
    if !(name.ends_with(".yml") || name.ends_with(".yaml")) {
        return None;
    }
    let resolved = resolved(path)?;
    let folder = resolved.parent()?;
    let in_github = matches!(
        file_name(Some(folder)),
        Some("workflows" | "workflow-templates")
    ) && file_name(folder.parent()) == Some(".github");
    if in_github {
        return Some(Kind::Workflow);
    }
    if matches!(name, "dependabot.yml" | "dependabot.yaml")
        && file_name(Some(folder)) == Some(".github")
    {
        return Some(Kind::Dependabot);
    }
    (name == ".pre-commit-config.yaml").then_some(Kind::PreCommit)
}

/// The folder that holds the `.github` folder of a workflow file.
fn workflow_root(path: &Path) -> Option<PathBuf> {
    Some(resolved(path)?.parent()?.parent()?.parent()?.to_path_buf())
}

/// The folder that holds the `.github` folder of a Dependabot config.
fn dependabot_root(path: &Path) -> Option<PathBuf> {
    Some(resolved(path)?.parent()?.parent()?.to_path_buf())
}

/// The absolute path. `std::path::absolute` keeps `..` as written, so a path with `..` has
/// its folder resolved on disk, as the kernel resolves it.
fn resolved(path: &Path) -> Option<PathBuf> {
    let path = std::path::absolute(path).ok()?;
    if !path.components().any(|c| c == Component::ParentDir) {
        return Some(path);
    }
    match (path.parent(), path.file_name()) {
        (Some(folder), Some(name)) => Some(fs::canonicalize(folder).ok()?.join(name)),
        _ => fs::canonicalize(&path).ok(),
    }
}

/// GitHub runs only the workflows at a repository's root: a folder outside any git repository,
/// or one with its own `.git` (a nested repository or submodule), counts as a root.
fn runs_here(root: &Path) -> bool {
    let has_git = |p: &Path| fs::symlink_metadata(p.join(".git")).is_ok();
    has_git(root) || !root.ancestors().skip(1).any(has_git)
}

/// The folder of the git repository that holds `path`: the nearest one above it with `.git`,
/// canonicalized so repository keys and path comparisons share one form across symlinks, macOS
/// `/tmp` and Windows `\\?\` prefixes.
fn git_root(path: &Path) -> Option<PathBuf> {
    let path = fs::canonicalize(path).ok()?;
    path.ancestors()
        .skip(1)
        .find(|p| fs::symlink_metadata(p.join(".git")).is_ok())
        .map(real)
}

/// The real path when it exists, else the path as given.
fn real(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Normalizes the path after `./` or `$/` lexically across both `/` and `\` separators.
/// Returns `None` when the reference cannot be resolved with certainty inside the repository
/// (escapes the repository root via `..`, contains `@`, control characters, or Windows-ambiguous
/// syntax such as `:`, `*`, `?`, or a trailing dot or space).
fn normalize_local_use(folder: &str) -> Option<Vec<String>> {
    if folder
        .chars()
        .any(|c| c.is_control() || matches!(c, '@' | ':' | '*' | '?'))
    {
        return None;
    }
    let mut parts = Vec::new();
    for segment in folder.split(['/', '\\']) {
        match segment {
            "" | "." => continue,
            ".." => {
                parts.pop()?;
            }
            part if part.ends_with(['.', ' ']) => return None,
            part => parts.push(part.to_string()),
        }
    }
    Some(parts)
}

impl Report {
    fn record_local_use(&mut self, folder: &str) {
        let Some(root) = self.local_root.clone() else {
            self.local_uses_unresolved_any = true;
            return;
        };
        let Some(parts) = normalize_local_use(folder) else {
            self.local_uses_unresolved.insert(root);
            return;
        };
        let has_parent = folder.split(['/', '\\']).any(|s| s == "..");
        let mut raw_cur = root.clone();
        let mut crossed_symlink = false;
        for seg in folder
            .split(['/', '\\'])
            .filter(|s| !s.is_empty() && *s != ".")
        {
            raw_cur.push(seg);
            if fs::symlink_metadata(&raw_cur).is_ok_and(|m| link(m.file_type(), &raw_cur)) {
                crossed_symlink = true;
                break;
            }
        }
        if crossed_symlink && has_parent {
            self.local_uses_unresolved.insert(root.clone());
        }
        let mut joined = root.clone();
        for part in &parts {
            joined.push(part);
        }
        if crossed_symlink && fs::canonicalize(&joined).is_err() {
            self.local_uses_unresolved.insert(root.clone());
        }
        self.local_uses.insert(real(&joined));
        let lower: Vec<String> = parts.iter().map(|s| s.to_lowercase()).collect();
        self.local_uses_rel.insert((root, lower));
    }
}

/// An action metadata file inside a git repository, in a test, example, fixture or benchmark
/// folder below the deepest explicit scan root (or nested repository root) covering it and
/// outside the repository's `.github`: test data unless a checked workflow or action uses it
/// with a local `uses: ./…` or `$/…`. Only defers when the scan covers the repository root so
/// partial subdirectory scans that never walked `.github/workflows` fail closed.
fn test_case_action(path: &Path, explicit_dirs: &[PathBuf]) -> bool {
    let Ok(abs) = fs::canonicalize(path) else {
        return false;
    };
    let Some(repo) = git_root(&abs) else {
        return false;
    };
    if !explicit_dirs.iter().any(|d| repo.starts_with(d)) {
        return false;
    }
    if abs
        .strip_prefix(&repo)
        .ok()
        .and_then(|rel| rel.components().next())
        .is_some_and(|c| {
            c.as_os_str()
                .to_str()
                .is_some_and(|s| s.eq_ignore_ascii_case(".github"))
        })
    {
        return false;
    }
    let base = explicit_dirs
        .iter()
        .filter(|d| abs.starts_with(d))
        .chain(std::iter::once(&repo).filter(|r| abs.starts_with(r)))
        .max_by_key(|d| d.components().count());
    let Some(base) = base else {
        return false;
    };
    super::inventory::test_data(&abs, base)
}

const COPY_TEST_ACTION: &str = "action in a test, example or benchmark folder that no checked workflow or action uses (pass it as a PATH to check it)";

/// Returns whether a deferred action `path` is referenced by any recorded local use (or by an
/// unresolved local use, failing closed).
fn deferred_action_used(path: &Path, report: &Report) -> bool {
    if report.local_uses_unresolved_any {
        return true;
    }
    let Ok(abs) = fs::canonicalize(path) else {
        return true;
    };
    let Some(folder) = abs.parent() else {
        return true;
    };
    if report.local_uses.contains(&real(folder)) {
        return true;
    }
    let Some(repo) = git_root(&abs) else {
        return true;
    };
    if report.local_uses_unresolved.contains(&repo) {
        return true;
    }
    let Ok(rel) = folder.strip_prefix(&repo) else {
        return true;
    };
    let mut rel_parts = Vec::new();
    for c in rel.components() {
        match c {
            std::path::Component::Normal(s) => match s.to_str() {
                Some(text) => rel_parts.push(text.to_lowercase()),
                None => return true,
            },
            std::path::Component::CurDir => {}
            _ => return true,
        }
    }
    report.local_uses_rel.contains(&(repo, rel_parts))
}

/// Checks each deferred action that a checked file uses, until no more are used; lists the rest
/// as skipped.
fn check_used_actions(report: &mut Report) {
    loop {
        let (used, rest): (Vec<PathBuf>, Vec<PathBuf>) = std::mem::take(&mut report.deferred)
            .into_iter()
            .partition(|path| deferred_action_used(path, report));
        report.deferred = rest;
        if used.is_empty() {
            break;
        }
        for path in used {
            check_file(&path, Kind::Action, report);
        }
    }
    for path in std::mem::take(&mut report.deferred) {
        report
            .skipped
            .push(json!({"path": shown(&path), "reason": COPY_TEST_ACTION}));
    }
}

/// `.github`, or the folder in it that GitHub reads workflows from.
fn github_folder(path: &Path) -> bool {
    match file_name(Some(path)) {
        Some(".github") => true,
        Some("workflows" | "workflow-templates") => file_name(path.parent()) == Some(".github"),
        _ => false,
    }
}

fn link(kind: fs::FileType, path: &Path) -> bool {
    kind.is_symlink() || (cfg!(windows) && super::input::linked(path))
}

/// Depth-first and in name order, without recursion so a deep tree cannot exhaust the stack.
fn walk(root: &Path, named: &HashSet<PathBuf>, explicit_dirs: &[PathBuf], report: &mut Report) {
    let mut pending = vec![(
        root.to_path_buf(),
        fs::symlink_metadata(root).map(|m| m.file_type()),
    )];
    let mut roots: HashMap<PathBuf, bool> = HashMap::new();
    while let Some((path, kind)) = pending.pop() {
        match kind {
            // Never followed. A runner reads a linked file after checkout, so one GitHub would
            // read is never a clean result.
            Ok(kind) if link(kind, &path) => {
                // A linked pre-commit or Dependabot config below a repository root is ignored.
                let ignored = match kind_of(&path) {
                    Some(Kind::PreCommit) => resolved(&path)
                        .and_then(|p| Some(p.parent()?.to_path_buf()))
                        .is_some_and(|base| {
                            !*roots
                                .entry(base.clone())
                                .or_insert_with(|| runs_here(&base))
                        })
                        .then_some("not at the git repository root, so pre-commit ignores it"),
                    Some(Kind::Dependabot) => dependabot_root(&path)
                        .is_some_and(|base| {
                            !*roots
                                .entry(base.clone())
                                .or_insert_with(|| runs_here(&base))
                        })
                        .then_some("not at the git repository root, so Dependabot ignores it"),
                    _ => None,
                };
                if let Some(reason) = ignored {
                    report
                        .skipped
                        .push(json!({"path": shown(&path), "reason": reason}));
                } else if kind_of(&path).is_some() || github_folder(&path) {
                    report.error(&shown(&path), "symbolic link (not followed)");
                }
            }
            Ok(kind) if kind.is_dir() => {
                if path != root && path.file_name().is_some_and(|n| n == ".git") {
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
            Ok(_) => match kind_of(&path) {
                Some(Kind::Workflow) => {
                    let base = workflow_root(&path);
                    let runs = base.is_none_or(|base| {
                        *roots
                            .entry(base.clone())
                            .or_insert_with(|| runs_here(&base))
                    });
                    if runs {
                        check_file(&path, Kind::Workflow, report);
                    } else {
                        report.skipped.push(json!({"path": shown(&path), "reason": "not at the git repository root, so GitHub ignores it"}));
                    }
                }
                Some(Kind::Action) if test_case_action(&path, explicit_dirs) => {
                    report.deferred.push(path)
                }
                Some(Kind::Action) => check_file(&path, Kind::Action, report),
                // pre-commit reads the config at the root of the repository it runs in.
                Some(Kind::PreCommit) => {
                    let base = resolved(&path).and_then(|p| Some(p.parent()?.to_path_buf()));
                    let runs = base.is_none_or(|base| {
                        *roots
                            .entry(base.clone())
                            .or_insert_with(|| runs_here(&base))
                    });
                    if runs {
                        check_file(&path, Kind::PreCommit, report);
                    } else {
                        report.skipped.push(json!({"path": shown(&path), "reason": "not at the git repository root, so pre-commit ignores it"}));
                    }
                }
                // Dependabot reads `.github/dependabot.yml` (or `.yaml`) at a repository root.
                Some(Kind::Dependabot) => {
                    let base = dependabot_root(&path);
                    let runs = base.is_none_or(|base| {
                        *roots
                            .entry(base.clone())
                            .or_insert_with(|| runs_here(&base))
                    });
                    if runs {
                        check_file(&path, Kind::Dependabot, report);
                    } else {
                        report.skipped.push(json!({"path": shown(&path), "reason": "not at the git repository root, so Dependabot ignores it"}));
                    }
                }
                None => {}
            },
            Err(error) => report.error(&shown(&path), &error.to_string()),
        }
    }
}

/// Checks each root (a folder, or one file read as an action when named `action.yml` or
/// `action.yaml`, as a pre-commit config when named `.pre-commit-config.yaml` and as a workflow
/// otherwise) and returns the result object.
pub fn scan(roots: &[PathBuf]) -> Result<Value> {
    scan_with_aliases(roots).map(|(result, _)| result)
}

fn scan_with_aliases(roots: &[PathBuf]) -> Result<(Value, HashMap<String, String>)> {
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
    // first given when they are the same). A named file is always checked, once, even when a
    // named folder holds it.
    let real: Vec<_> = roots.iter().map(|r| fs::canonicalize(r).ok()).collect();
    let named: HashSet<PathBuf> = roots
        .iter()
        .zip(&real)
        .filter(|(root, _)| root.is_file())
        .filter_map(|(_, real)| real.clone())
        .collect();
    let explicit_dirs: Vec<PathBuf> = roots
        .iter()
        .zip(&real)
        .filter(|(root, _)| root.is_dir())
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
    let advisories = match known_vulns::Advisories::open() {
        Ok((advisories, status)) => {
            report.advisories = Some(advisories);
            status
        }
        Err(why) => json!({"checked": false, "reason": redact(&why)}),
    };
    for (i, root) in roots.iter().enumerate() {
        if inner(i) {
            continue;
        }
        if root.is_file() {
            let kind = match file_name(Some(root)) {
                Some("action.yml" | "action.yaml") => Kind::Action,
                Some(".pre-commit-config.yaml") if kind_of(root) != Some(Kind::Workflow) => {
                    Kind::PreCommit
                }
                Some("dependabot.yml" | "dependabot.yaml")
                    if kind_of(root) != Some(Kind::Workflow) =>
                {
                    Kind::Dependabot
                }
                _ => Kind::Workflow,
            };
            check_file(root, kind, &mut report);
        } else {
            walk(root, &named, &explicit_dirs, &mut report);
        }
    }
    check_used_actions(&mut report);
    let mut result = json!({
        "findings": report.findings,
        "files_scanned": report.files,
        "unchecked": report.unchecked,
        "unverified": report.unverified,
        "advisories": advisories,
        "skipped": report.skipped,
        "errors": report.errors,
    });
    result["status"] = json!(status(&result));
    Ok((result, report.legacy_fingerprints))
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
    } else if !list("errors").is_empty() || result["files_scanned"].as_u64() == Some(0) {
        "unknown"
    } else {
        "no-issues-found"
    }
}

const BASELINE: baseline::Kind = baseline::Kind {
    schema: "vorda-workflows-baseline/v1",
    name: "workflows",
    status,
};

/// `text` made safe to print as part of one line: control characters (such as a newline or the
/// escape that starts a terminal sequence) and bidirectional format characters are written as
/// Rust escapes (`\n`, `\u{1b}`), so a value from a scanned file cannot start a new line, rewrite
/// the screen or reorder what is shown. The second `#` of `##` is written `\u{23}` too: CI
/// runners read `##[command]` and `##vso[` anywhere in a line. JSON output needs no such step.
fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let format = matches!(
            c,
            '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        );
        if c.is_control() || format {
            out.extend(c.escape_default());
        } else if c == '#' && out.ends_with('#') {
            out.push_str("\\u{23}");
        } else {
            out.push(c);
        }
    }
    out
}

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
        let at = match (finding["job"].as_str(), finding["step"].as_u64()) {
            (Some(job), Some(step)) => format!(" (job {}, step {step})", plain(job)),
            (Some(job), None) => format!(" (job {})", plain(job)),
            (None, Some(step)) => format!(" (step {step})"),
            (None, None) => String::new(),
        };
        out.push_str(&format!(
            "{}{}:{}:{}: {}: {}{at}{mark}\n",
            terminal.map_or(String::new(), |color| findings_cli::tag(finding, color)),
            plain(finding["path"].as_str().unwrap_or("")),
            finding["line"],
            finding["column"],
            finding["rule"].as_str().unwrap_or(""),
            plain(finding["message"].as_str().unwrap_or("")),
        ));
    }
    let files = match result["files_scanned"].as_u64().unwrap_or(0) {
        1 => "1 workflow or action file".to_string(),
        n => format!("{n} workflow or action files"),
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
    let summary = match (open.len(), list("errors").len()) {
        (0, 0) if result["files_scanned"].as_u64() == Some(0) => {
            "Not a clean result (exit 2): no workflow or action files found".to_string()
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
    let unchecked = list("unchecked");
    let actions = unchecked
        .iter()
        .filter(|u| u["rule"] == "known-vulnerable-actions")
        .count();
    let scripts = unchecked
        .iter()
        .filter(|u| u["rule"] == "dangerous-triggers")
        .count();
    let registries = unchecked
        .iter()
        .filter(|u| u["rule"] == "use-trusted-publishing")
        .count();
    let npm = unchecked
        .iter()
        .filter(|u| u["rule"] == "npm-command")
        .count();
    let packages = unchecked
        .iter()
        .filter(|u| u["rule"] == "package-command")
        .count();
    let tools = unchecked
        .iter()
        .filter(|u| u["rule"] == "unpinned-tools")
        .count();
    let decoded = unchecked
        .iter()
        .filter(|u| u["rule"] == "unredacted-secrets")
        .count();
    let apps = unchecked
        .iter()
        .filter(|u| u["rule"] == "github-app")
        .count();
    // A hook repository that is not checked has one row for each of the two rules.
    let hooks = unchecked
        .iter()
        .filter(|u| u["rule"] == "archived-uses" || u["rule"] == "typosquat-uses")
        .count();
    let dependabot = unchecked
        .iter()
        .filter(|u| u["rule"] == "dependabot-cooldown")
        .count();
    let mut notes = String::new();
    match scripts {
        0 => {}
        1 => notes.push_str("; 1 nested shell script scan reached its limit; remaining script text could not be checked"),
        n => notes.push_str(&format!("; {n} nested shell script scans reached their limit; remaining script text could not be checked")),
    }
    match unchecked.len()
        - actions
        - scripts
        - registries
        - npm
        - packages
        - tools
        - decoded
        - apps
        - hooks
        - dependabot
    {
        0 => {}
        1 => notes.push_str("; 1 image set by an expression could not be checked offline"),
        n => notes.push_str(&format!(
            "; {n} images set by expressions could not be checked offline"
        )),
    }
    match npm {
        0 => {}
        1 => notes.push_str("; 1 npm command could not be checked offline"),
        n => notes.push_str(&format!("; {n} npm commands could not be checked offline")),
    }
    match packages {
        0 => {}
        1 => notes.push_str("; 1 package command could not be checked offline"),
        n => notes.push_str(&format!(
            "; {n} package commands could not be checked offline"
        )),
    }
    match hooks.div_ceil(2) {
        0 => {}
        1 => notes.push_str("; 1 pre-commit hook repository address could not be read, so it was not checked"),
        n => notes.push_str(&format!("; {n} pre-commit hook repository addresses could not be read, so they were not checked")),
    }
    match dependabot {
        0 => {}
        1 => notes.push_str("; 1 Dependabot cooldown setting could not be checked offline"),
        n => notes.push_str(&format!(
            "; {n} Dependabot cooldown settings could not be checked offline"
        )),
    }
    match tools {
        0 => {}
        1 => notes.push_str("; 1 tool version could not be checked offline"),
        n => notes.push_str(&format!("; {n} tool versions could not be checked offline")),
    }
    match decoded {
        0 => {}
        1 => notes.push_str("; 1 fromJSON() of text built from a secret could not be checked"),
        n => notes.push_str(&format!(
            "; {n} fromJSON() calls on text built from a secret could not be checked"
        )),
    }
    match apps {
        0 => {}
        1 => notes.push_str("; 1 GitHub App token step could not be checked offline"),
        n => notes.push_str(&format!(
            "; {n} GitHub App token steps could not be checked offline"
        )),
    }
    match registries {
        0 => {}
        1 => notes.push_str("; 1 dynamic publishing registry could not be checked offline"),
        n => notes.push_str(&format!(
            "; {n} dynamic publishing registries could not be checked offline"
        )),
    }
    match actions {
        0 => {}
        1 => notes.push_str("; 1 action ref could not be checked for known vulnerabilities"),
        n => notes.push_str(&format!(
            "; {n} action refs could not be checked for known vulnerabilities"
        )),
    }
    match list("unverified").len() {
        0 => {}
        1 => notes.push_str(
            "; 1 commit pin is clear only by its version comment, which was not verified",
        ),
        n => notes.push_str(&format!(
            "; {n} commit pins are clear only by their version comments, which were not verified"
        )),
    }
    if notes.is_empty() {
        out.push_str(&format!("{summary}.\n"));
    } else {
        out.push_str(&format!("{summary}{notes} (see --json).\n"));
    }
    out
}

/// `vorda workflows [PATH ...] [--json | --sarif | --format FORMAT]`: returns the exit code.
pub fn command(args: &[String]) -> Result<i32> {
    let mut roots = Vec::new();
    let mut output = findings_cli::Outputs::default();
    // The baseline file, and whether it is to be written.
    let mut baseline: Option<(PathBuf, bool)> = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                crate::cli::print_help(HELP)?;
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
                    "unrecognized workflows argument: {}",
                    plain(&redact(arg))
                )))
            }
        }
    }
    let output = output.resolve()?;
    if roots.is_empty() {
        roots.push(PathBuf::from("."));
    }
    let entries = match &baseline {
        Some((file, write)) => Some(baseline::load(&BASELINE, file, *write)?),
        None => None,
    };
    let (mut result, aliases) = scan_with_aliases(&roots)?;
    let mut written = None;
    if let (Some((file, write)), Some(mut entries)) = (&baseline, entries) {
        if *write {
            entries = baseline::updated_with_aliases(entries, &result, false, &aliases);
            baseline::write(&BASELINE, file, &entries)?;
            written = Some(entries.len());
        }
        baseline::apply_with_aliases(&BASELINE, &mut result, &entries, file, true, &aliases);
    }
    if output == findings_cli::Output::Sarif {
        let log = sarif_log(&result);
        crate::cli::emit(&format!("{}\n", serde_json::to_string_pretty(&log)?))?;
    } else if output == findings_cli::Output::Json {
        crate::cli::emit(&crate::cli::json_output(&result)?)?;
    } else {
        crate::cli::emit(&text(&result, findings_cli::terminal()))?;
        if baseline.is_some() {
            baseline::notes(&result, written);
        }
        for skipped in result["skipped"].as_array().into_iter().flatten() {
            eprintln!(
                "Skipped {}: {}",
                plain(skipped["path"].as_str().unwrap_or("")),
                plain(skipped["reason"].as_str().unwrap_or(""))
            );
        }
        if result["advisories"]["checked"] == false {
            eprintln!(
                "Known-vulnerable actions were not checked: {}",
                plain(result["advisories"]["reason"].as_str().unwrap_or(""))
            );
        }
        for error in result["errors"].as_array().into_iter().flatten() {
            eprintln!(
                "Could not check {}: {}",
                plain(error["path"].as_str().unwrap_or("")),
                plain(error["error"].as_str().unwrap_or(""))
            );
        }
    }
    Ok(match result["status"].as_str() {
        Some("unknown") => 2,
        Some("issues-found") => 3,
        _ => 0,
    })
}

/// Each rule with the one line SARIF shows for it.
const RULES: [(&str, &str); 30] = [
    (
        "unpinned-uses",
        "Unpinned action, reusable workflow or Docker image in uses",
    ),
    (
        "unpinned-images",
        "Unpinned job container, service or Docker action image",
    ),
    (
        "dangerous-triggers",
        "Dangerous workflow trigger, or checkout or fetch of event code",
    ),
    (
        "excessive-permissions",
        "Broad, shared write or missing GITHUB_TOKEN permissions",
    ),
    (
        "template-injection",
        "Event or input ${{ }} expression in run or github-script",
    ),
    ("bot-conditions", "Job or step if: that trusts a bot actor"),
    (
        "unsound-condition",
        "Always-true if: mixing ${{ }} with other text",
    ),
    (
        "unsound-contains",
        "Job or step if: calling contains() on fixed text",
    ),
    (
        "unsound-ternary",
        "Always-false middle value in a && b || c expression",
    ),
    (
        "github-env",
        "Outside, input or unchecked text written to GITHUB_ENV or GITHUB_PATH",
    ),
    (
        "artipacked",
        "Checkout token left in .git and uploaded in an artifact",
    ),
    (
        "cache-poisoning",
        "Cache restored in a release job, or cache writes on a dangerous trigger",
    ),
    (
        "unsafe-checkout",
        "actions/checkout with allow-unsafe-pr-checkout turned on or opaque with: inputs",
    ),
    (
        "secrets-inherit",
        "Reusable workflow call that passes every secret",
    ),
    (
        "overprovisioned-secrets",
        "Expression that loads the whole secrets context",
    ),
    (
        "secrets-outside-env",
        "Secret read by a job without a deployment environment",
    ),
    (
        "insecure-commands",
        "ACTIONS_ALLOW_UNSECURE_COMMANDS turned on",
    ),
    (
        "use-trusted-publishing",
        "Package publishing configured without trusted publishing",
    ),
    (
        "adhoc-packages",
        "Package installation outside the project lockfile",
    ),
    (
        "obfuscation",
        "Noncanonical action paths or opaque workflow expressions",
    ),
    (
        "github-app",
        "GitHub App token for every repository or permission, or never revoked",
    ),
    (
        "known-vulnerable-actions",
        "Action or reusable workflow with a published security advisory",
    ),
    (
        "unredacted-secrets",
        "Secret decoded by fromJSON into values log masking does not hide",
    ),
    (
        "archived-uses",
        "Action or reusable workflow from an archived repository",
    ),
    (
        "typosquat-uses",
        "Action or reusable workflow named like a popular repository",
    ),
    (
        "unpinned-tools",
        "Setup step that installs the newest tool release",
    ),
    (
        "ref-version-mismatch",
        "Commit SHA pin whose version comment does not match the pinned release",
    ),
    (
        "misfeature",
        "Brittle GitHub Actions feature (setup-python pip-install or Windows cmd shell)",
    ),
    (
        "dependabot-cooldown",
        "Dependabot version updates wait fewer than 7 days for newly published releases",
    ),
    (
        "self-repository",
        "Workspace-relative ./ action or workflow reference instead of $/ self-repository syntax",
    ),
];

/// The result as a SARIF 2.1.0 log (`--sarif`): high findings are errors, medium warnings and
/// low notes; files that could not be checked are error notifications, and unchecked rows note
/// notifications.
fn sarif_log(result: &Value) -> Value {
    let rules: Vec<sarif::Rule> = RULES
        .iter()
        .map(|&(id, description)| sarif::Rule { id, description })
        .collect();
    let text = |value: &Value, key: &str| value[key].as_str().unwrap_or("").to_string();
    let list = |key: &str| result[key].as_array().cloned().unwrap_or_default();
    let findings: Vec<sarif::Finding> = list("findings")
        .iter()
        .map(|finding| {
            let properties = ["severity", "job", "step"]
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
                    "vorda-workflow-place-v1:",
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
    // An unknown result never reads as a successful run, even with nothing listed in errors.
    if problems.is_empty() && result["status"] == "unknown" {
        problems.push("no workflow or action files found".into());
    }
    let mut log = sarif::log(&rules, &findings, &problems);
    if let Some(notes) =
        log["runs"][0]["invocations"][0]["toolExecutionNotifications"].as_array_mut()
    {
        notes.extend(list("unchecked").iter().map(|row| {
            let rule = row["rule"].as_str();
            let (path, line) = (text(row, "path"), row["line"].as_u64());
            let place = line.map_or(path.clone(), |line| format!("{path}:{line}"));
            let what = rule.unwrap_or("unchecked");
            let message = format!("{place}: {what}: {}", text(row, "reason"));
            sarif::note(rule, &message, &path, line, row["column"].as_u64())
        }));
    }
    log
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(text: &str) -> (Tree, usize) {
        parse(text).unwrap().unwrap()
    }

    #[test]
    fn marks_point_at_values_in_block_flow_and_quoted_styles() {
        let (t, root) = tree("a: x\nb: {c: \"y\"}\nd:\n  - 'z'\ne: >-\n   folded\n");
        let at = |n: usize| t.mark(n);
        assert_eq!(at(t.get(root, "a").unwrap()), (1, 4));
        assert_eq!(at(t.get(t.get(root, "b").unwrap(), "c").unwrap()), (2, 8));
        assert_eq!(at(t.seq(t.get(root, "d").unwrap())[0]), (4, 5));
        assert_eq!(at(t.get(root, "e").unwrap()), (6, 4));
    }

    #[test]
    fn aliases_share_their_anchor_and_keep_their_own_mark() {
        let (t, root) = tree("a: &x {k: v}\nb: *x\n");
        let b = t.get(root, "b").unwrap();
        assert_eq!(t.resolve(b), (t.get(root, "a").unwrap(), Some((2, 4))));
        assert_eq!(t.str(t.get(b, "k").unwrap()), Some("v"));
    }

    #[test]
    fn bad_documents_are_refused() {
        assert!(parse("").unwrap().is_none());
        for bad in [
            "a: [unclosed\n",
            "a: 1\n---\nb: 2\n",
            "a: *nowhere\n",
            "a: &x {b: 1}\nc:\n  <<: *x\n",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        let deep = format!("{}{}", "[".repeat(MAX_DEPTH + 1), "]".repeat(MAX_DEPTH + 1));
        assert!(parse(&deep).err().unwrap().contains("nested"));
    }

    #[test]
    fn refs_digests_and_matrix_expressions_are_classified() {
        assert!(is_full_sha("3d3c42e5aac5ba805825da76410c181273ba90b1"));
        assert!(!is_full_sha("3d3c42e"));
        assert!(has_digest(&format!("alpine@sha256:{}", "a".repeat(64))));
        assert!(has_digest(&format!("alpine:3@sha256:{}", "a".repeat(64))));
        assert!(!has_digest("alpine@sha256:abc"));
        assert_eq!(
            matrix_ref("node:${{ matrix.node }}-slim"),
            Some(("node:", "node", "-slim"))
        );
        assert_eq!(matrix_ref("${{ matrix.a }}${{ matrix.b }}"), None);
        assert_eq!(matrix_ref("${{ inputs.image }}"), None);
    }
}
