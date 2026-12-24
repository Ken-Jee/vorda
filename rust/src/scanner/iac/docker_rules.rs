//! The Dockerfile rules of `vorda iac`. One forward pass per stage keeps the variables each
//! instruction sees; a child stage starts from its parent's end state and runs the parent's
//! `ONBUILD` instructions first. No secret value is ever kept: a finding shows a variable's name,
//! a URL without its user info and query, or nothing.

mod exec_form;
mod pinning;

use super::dockerfile::{expand, pairs, Base, Budget, File, Instruction, Scope};

use super::shell::{self, Pipeline, Word};
use crate::scanner::secrets::{redact, redact_cut};
pub(super) use exec_form::RULES as EXEC_FORM_RULES;
pub(super) use pinning::RULES as PINNING_RULES;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};

/// The longest value copied into a finding.
const MAX_SHOWN: usize = 200;
/// The work charged for each finding kept, which bounds the memory findings take.
const FINDING_WORK: u64 = 2_000;

pub(super) struct Found {
    pub rule: &'static str,
    pub severity: &'static str,
    /// The instruction it is about (an index into `File::instructions`).
    pub at: usize,
    pub stage: usize,
    /// The JSON key the value is shown under (`image`, `user`, `variable`, `source`, `port`).
    pub key: &'static str,
    /// The value shown, redacted and cut to `MAX_SHOWN` characters; empty for none.
    pub value: String,
    /// What the fingerprint is built from: the shown value, or for a token a hash of the whole
    /// redacted instruction.
    pub id: String,
    pub message: &'static str,
}

pub(super) struct Unchecked {
    pub at: usize,
    pub value: String,
    pub reason: &'static str,
}

#[derive(Default)]
pub(super) struct Results {
    pub found: Vec<Found>,
    pub unchecked: Vec<Unchecked>,
}

/// Where a finding is: the instruction, its stage and the budget.
#[derive(Clone, Copy)]
struct At<'a> {
    at: usize,
    stage: usize,
    budget: &'a Budget,
}

impl Results {
    fn add(
        &mut self,
        here: At,
        rule: &'static str,
        severity: &'static str,
        shown: (&'static str, &str),
        message: &'static str,
    ) {
        here.budget.spend(FINDING_WORK);
        let value = redact_cut(shown.1, MAX_SHOWN);
        self.found.push(Found {
            rule,
            severity,
            at: here.at,
            stage: here.stage,
            key: shown.0,
            id: value.clone(),
            value,
            message,
        });
    }

    /// `hardcoded-secret` (high) for a token. Nothing of it is shown; the fingerprint is a hash
    /// of the whole redacted text, so a different token in the same place is a new finding.
    fn token(&mut self, here: At, hash: String) {
        here.budget.spend(FINDING_WORK);
        self.found.push(Found {
            rule: "hardcoded-secret",
            severity: "high",
            at: here.at,
            stage: here.stage,
            key: "value",
            value: String::new(),
            id: format!("token:{hash}"),
            message: messages::TOKEN,
        });
    }

    fn unchecked(&mut self, here: At, value: &str, reason: &'static str) {
        here.budget.spend(FINDING_WORK);
        self.unchecked.push(Unchecked {
            at: here.at,
            value: redact_cut(value, MAX_SHOWN),
            reason,
        });
    }
}

pub(super) fn check(file: &File, budget: &Budget) -> Results {
    let mut out = Results::default();
    let n = file.stages.len();
    // Each stage's end state, and whether its chain of parents is known.
    let mut ends: Vec<Scope> = Vec::with_capacity(n);
    let mut known: Vec<bool> = Vec::with_capacity(n);
    let chain = final_chain(file);
    for (s, stage) in file.stages.iter().enumerate() {
        if budget.spent() {
            break;
        }
        let here = |at| At {
            at,
            stage: s,
            budget,
        };
        let (mut scope, ok) = match stage.parent {
            Base::Stage(p) => {
                budget.spend(ends[p].size());
                (ends[p].clone(), known[p])
            }
            Base::Image => (Scope::default(), true),
            Base::Unknown => (Scope::default(), false),
        };
        // The scope before this stage's own instructions: the user it inherits is not its own.
        scope.user = scope
            .user
            .filter(|_| matches!(stage.parent, Base::Stage(_)));
        from_image(file, here(stage.from), &mut out);
        let inherited: Vec<usize> = match stage.parent {
            Base::Stage(p) => file.stages[p]
                .body
                .clone()
                .filter(|&i| file.instructions[i].inner.is_some())
                .collect(),
            _ => Vec::new(),
        };
        for at in inherited.into_iter().chain(stage.body.clone()) {
            budget.spend(1);
            let ins = &file.instructions[at];
            // A stage's own `ONBUILD` runs only in its children, where its token, `RUN` and
            // `verification-disabled` setting rules are not reported again.
            let inherited = !stage.body.contains(&at);
            let ins = match &ins.inner {
                Some(inner) if inherited => inner,
                Some(inner) => {
                    if token_hash(inner, budget).is_none() {
                        match inner.keyword.as_str() {
                            "RUN" => run(inner, here(at), &scope, &mut out),
                            "ENV" | "ARG" => insecure_settings(file, inner, here(at), &mut out),
                            _ => {}
                        }
                    }
                    continue;
                }
                None => ins,
            };
            let in_final = chain.contains(&s);
            instruction(file, ins, here(at), &scope, in_final, inherited, &mut out);
            scope.apply(file, ins, at, budget);
        }
        ends.push(scope);
        known.push(ok);
    }
    // Lines the stage walk does not check for tokens: global `ARG`s, `FROM`s and a stage's own
    // `ONBUILD`s.
    let first = file.stages.first().map_or(0, |s| s.from);
    for (at, ins) in file.instructions.iter().enumerate() {
        let ins = match &ins.inner {
            Some(inner) => inner,
            None if at < first || ins.keyword == "FROM" => ins,
            None => continue,
        };
        let here = At {
            at,
            stage: stage_of(file, at),
            budget,
        };
        if let Some(hash) = token_hash(ins, budget) {
            out.token(here, hash);
        } else if at < first {
            secret_names(file, ins, here, &mut out);
            insecure_settings(file, ins, here, &mut out);
        }
    }
    if !budget.spent() {
        root_user(file, &ends, &known, budget, &mut out);
        exec_form::check(file, budget, &mut out);
    }
    out
}

fn stage_of(file: &File, at: usize) -> usize {
    file.stages.iter().rposition(|s| s.from <= at).unwrap_or(0)
}

/// The final stage and the stages it is built on, final first.
fn final_chain(file: &File) -> Vec<usize> {
    let mut chain = vec![file.stages.len() - 1];
    while let Base::Stage(p) = file.stages[chain[chain.len() - 1]].parent {
        chain.push(p);
    }
    chain
}

/// The rules for one instruction, with the variables it sees.
fn instruction(
    file: &File,
    ins: &Instruction,
    here: At,
    scope: &Scope,
    in_final: bool,
    inherited: bool,
    out: &mut Results,
) {
    if let Some(hash) = token_hash(ins, here.budget) {
        if !inherited {
            out.token(here, hash);
        }
        return;
    }
    match ins.keyword.as_str() {
        "ENV" | "ARG" => {
            if in_final {
                secret_names(file, ins, here, out);
            }
            if !inherited {
                insecure_settings(file, ins, here, out);
            }
        }
        "ADD" => add(file, ins, here, scope, out),
        "COPY" => {
            if let Some(from) = ins.flag("from") {
                from_flag(file, from, here, out);
            }
        }
        "RUN" => {
            if !inherited {
                run(ins, here, scope, out);
            }
            for (name, value) in &ins.flags {
                if !name.eq_ignore_ascii_case("mount") {
                    continue;
                }
                if let Some(from) = value.split(',').find_map(|o| o.strip_prefix("from=")) {
                    from_flag(file, from, here, out);
                }
            }
        }
        "EXPOSE" => expose(file, ins, here, scope, out),
        _ => {}
    }
}

/// A hash of the redacted text when Vorda's secret rules find a token anywhere in the
/// instruction, heredoc bodies included.
fn token_hash(ins: &Instruction, budget: &Budget) -> Option<String> {
    let mut text = ins.args.clone();
    for body in &ins.heredocs {
        text.push('\n');
        text.push_str(body);
    }
    for (name, value) in &ins.flags {
        text.push_str(&format!(" --{name}={value}"));
    }
    budget.spend(text.len() as u64 * 2);
    let redacted = redact(&text);
    (redacted != text).then(|| {
        Sha256::digest(redacted.as_bytes())[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    })
}

/// Words that mark a variable as holding a secret when they end its name.
const SECRET_WORDS: [&str; 8] = [
    "PASSWORD",
    "PASSWD",
    "PWORD",
    "SECRET",
    "TOKEN",
    "APIKEY",
    "CREDENTIAL",
    "CREDENTIALS",
];
/// Words before a final `KEY` that make it a secret key (`API_KEY`, `PRIVATE_KEY`).
const KEY_WORDS: [&str; 5] = ["API", "PRIVATE", "ACCESS", "SECRET", "AUTH"];

/// The parts of a variable name in upper case: split on `_`, `-` and `.`, and where a lower-case
/// letter is followed by an upper-case one (`apiKey`).
fn name_parts(name: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut part = String::new();
    let mut lower = false;
    for c in name.chars() {
        if matches!(c, '_' | '-' | '.') {
            parts.push(std::mem::take(&mut part));
            lower = false;
            continue;
        }
        if c.is_ascii_uppercase() && lower {
            parts.push(std::mem::take(&mut part));
        }
        lower = c.is_ascii_lowercase();
        part.push(c.to_ascii_uppercase());
    }
    parts.push(part);
    parts.retain(|p| !p.is_empty());
    parts
}

/// A name whose last part (after a trailing number or `BASE`) is a secret word: `DB_PASSWORD`,
/// `NPM_TOKEN2`, `SECRET_KEY_BASE`, but not `TOKEN_URL` or `ACCESS_TOKEN_EXPIRE_MINUTES`.
pub(super) fn secret_name(name: &str) -> bool {
    let mut parts = name_parts(name);
    while parts.len() > 1
        && parts
            .last()
            .is_some_and(|p| p == "BASE" || p.bytes().all(|b| b.is_ascii_digit()))
    {
        parts.pop();
    }
    match parts.as_slice() {
        [.., last] if SECRET_WORDS.contains(&last.as_str()) => true,
        [.., before, last] => last == "KEY" && KEY_WORDS.contains(&before.as_str()),
        _ => false,
    }
}

/// A value that is clearly not a secret: empty, a boolean, a small number or a path.
pub(super) fn placeholder(value: &str) -> bool {
    let v = value.trim_matches(['"', '\'']).trim();
    v.is_empty()
        || matches!(
            v.to_ascii_lowercase().as_str(),
            "true" | "false" | "yes" | "no" | "on" | "off"
        )
        || (v.len() <= 5 && v.bytes().all(|b| b.is_ascii_digit()))
        || v.starts_with('/')
}

/// `hardcoded-secret` by name, in the final stage and the stages it is built on: an `ENV` with a
/// secret-like name keeps its value in the image (medium), as does an `ARG` default (medium); an
/// `ARG` with no default still lands in the image history when used (low). Only the name is shown.
fn secret_names(file: &File, ins: &Instruction, here: At, out: &mut Results) {
    for (name, value) in pairs(&ins.keyword, &ins.args, file.escape, here.budget) {
        if !secret_name(&name) {
            continue;
        }
        let (severity, message) = match value.as_deref() {
            Some(v) if placeholder(v) => continue,
            Some(_) => ("medium", messages::SECRET_VALUE),
            None if ins.keyword == "ARG" => ("low", messages::SECRET_ARG),
            None => continue,
        };
        out.add(
            here,
            "hardcoded-secret",
            severity,
            ("variable", &name),
            message,
        );
    }
}

/// `verification-disabled` (medium): an `ENV` value or `ARG` default that turns off TLS or
/// signature checks for later `RUN`s. Only the name is shown.
fn insecure_settings(file: &File, ins: &Instruction, here: At, out: &mut Results) {
    for (name, value) in pairs(&ins.keyword, &ins.args, file.escape, here.budget) {
        if let Some(name) = value.and_then(|v| insecure_variable(&name, &v)) {
            out.add(
                here,
                "verification-disabled",
                "medium",
                ("variable", &name),
                messages::VERIFICATION,
            );
        }
    }
}

/// A URL without its user info and query, which can hold credentials or signatures.
fn safe_url(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let rest = rest.split(['?', '#']).next().unwrap_or(rest);
    // User info can hold an unescaped `/`, so everything up to an `@` after a `:` goes.
    let rest = match rest.rfind('@') {
        Some(at) if rest[..at].contains(':') => &rest[at + 1..],
        _ => rest,
    };
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let host = host.rsplit('@').next().unwrap_or(host);
    format!("{scheme}://{host}{path}")
}

/// Tar archives, which `ADD` unpacks; that is what `ADD` is for, so they are not reported.
const ARCHIVES: [&str; 12] = [
    ".tar",
    ".tar.gz",
    ".tgz",
    ".tar.bz2",
    ".tbz2",
    ".tbz",
    ".tar.xz",
    ".txz",
    ".tar.zst",
    ".tzst",
    ".tar.lz",
    ".tar.lzma",
];

/// Non-archive single-file extensions that `ADD` never unpacks as a tar archive. When an
/// unexpanded single-source `ADD` without `--checksum` either names one of these extensions at
/// the end of the source path or copies into a destination ending in one, `ADD` is being used
/// where `COPY` belongs (BuildKit extracts tar archives into a directory, not a single file).
const SINGLE_FILE_EXTS: &[&str] = &[
    ".apk", ".bash", ".bat", ".bin", ".cer", ".cfg", ".cjs", ".cmd", ".conf", ".crt", ".css",
    ".csv", ".deb", ".dll", ".dylib", ".ear", ".egg", ".env", ".exe", ".gem", ".go", ".html",
    ".ini", ".jar", ".java", ".js", ".json", ".key", ".lock", ".md", ".mjs", ".msi", ".nupkg",
    ".pdf", ".pem", ".php", ".pkg", ".pl", ".ps1", ".pub", ".py", ".rb", ".rpm", ".rs", ".sh",
    ".so", ".sql", ".toml", ".ts", ".txt", ".vsix", ".war", ".wasm", ".whl", ".xml", ".yaml",
    ".yml", ".zsh",
];

/// Whether `path` names a single non-archive file by extension (a trailing `/` or `\` gives an
/// empty basename, so directories never match, and tar archive extensions are excluded).
fn has_single_file_ext(path: &str) -> bool {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let lower = name.to_ascii_lowercase();
    SINGLE_FILE_EXTS.iter().any(|ext| lower.ends_with(ext))
}

/// `remote-add` (medium): `ADD` of an `http(s)` URL without `--checksum`, or of a git repository not
/// pinned to a commit. `add-instead-of-copy` (low): `ADD` of local files that are not tar archives.
fn add(file: &File, ins: &Instruction, here: At, scope: &Scope, out: &mut Results) {
    let checksum = ins.flag("checksum").is_some_and(|c| !c.is_empty());
    let mut words = match &ins.exec {
        Some(words) => words.clone(),
        None => super::dockerfile::raw_words(&ins.args, file.escape, here.budget),
    };
    let dest = words.pop();
    let dest_expanded = dest
        .as_deref()
        .and_then(|d| expand(d, &|k| scope.get(k), file.escape, here.budget));
    let sources: Vec<&String> = words
        .iter()
        .filter(|w| {
            !w.starts_with("<<")
                && !w
                    .trim_start_matches(|c: char| c.is_ascii_digit())
                    .starts_with("<<")
        })
        .collect();
    let single_source = !checksum && sources.len() == 1;
    let single_file_dest =
        single_source && dest_expanded.as_deref().is_some_and(has_single_file_ext);
    let mut local = !ins.heredocs.is_empty();
    for raw in sources {
        let Some(source) = expand(raw, &|k| scope.get(k), file.escape, here.budget) else {
            // Unexpanded, so quotes are still in it and the scheme may be a variable.
            let bare = raw.replace(['"', '\''], "");
            let shown = if bare.contains("://") {
                safe_url(&bare)
            } else {
                let bare = bare.split('#').next().unwrap_or("");
                bare.rsplit('@').next().unwrap_or(bare).to_string()
            };
            out.unchecked(here, &shown, messages::UNKNOWN_SOURCE);
            let lower = bare.to_ascii_lowercase();
            let remote = lower.contains("://") || lower.starts_with("git@");
            let var_url_prefix = bare.starts_with('$') && bare.contains('/');
            if single_source
                && !remote
                && !var_url_prefix
                && (single_file_dest || (!bare.starts_with('$') && has_single_file_ext(&bare)))
            {
                local = true;
            }
            continue;
        };
        let lower = source.to_ascii_lowercase();
        let url = lower.starts_with("http://") || lower.starts_with("https://");
        let before_fragment = lower.split('#').next().unwrap_or("");
        let git = lower.starts_with("git@")
            || lower.starts_with("git://")
            || lower.starts_with("ssh://")
            || (url && before_fragment.ends_with(".git"));
        if git {
            let reference = source
                .split_once('#')
                .map(|(_, r)| r.split(':').next().unwrap_or(""));
            let pinned = reference
                .is_some_and(|r| r.len() == 40 && r.bytes().all(|b| b.is_ascii_hexdigit()));
            if !checksum && !pinned {
                let shown = if source.contains("://") {
                    safe_url(&source)
                } else {
                    source.split('#').next().unwrap_or("").to_string()
                };
                out.add(
                    here,
                    "remote-add",
                    "medium",
                    ("source", &shown),
                    messages::REMOTE_GIT,
                );
                return;
            }
        } else if url {
            if !checksum {
                out.add(
                    here,
                    "remote-add",
                    "medium",
                    ("source", &safe_url(&source)),
                    messages::REMOTE_URL,
                );
                return;
            }
        } else if !ARCHIVES.iter().any(|ext| lower.ends_with(ext)) {
            local = true;
        }
    }
    if local {
        out.add(
            here,
            "add-instead-of-copy",
            "low",
            ("source", ""),
            messages::ADD_LOCAL,
        );
    }
}

/// `unpinned-image` for a stage's `FROM`.
fn from_image(file: &File, here: At, out: &mut Results) {
    let stage = &file.stages[here.stage];
    match (&stage.parent, &stage.resolved) {
        (Base::Stage(_), _) => {}
        (_, None) => out.unchecked(here, &stage.base, messages::UNKNOWN_IMAGE),
        (_, Some(image)) => pin(image, here, out),
    }
}

/// `unpinned-image` for `COPY --from=` and `RUN --mount=from=`, which BuildKit never expands: a
/// number is a stage index, a stage name is that stage, and anything else is an image.
fn from_flag(file: &File, from: &str, here: At, out: &mut Results) {
    if from.contains('$') {
        return out.unchecked(here, from, messages::FROM_VARIABLE);
    }
    if file.stage_named(from).is_none() && !from.bytes().all(|b| b.is_ascii_digit()) {
        pin(from, here, out);
    }
}

/// `unpinned-image`: an image not pinned by `@sha256:` digest. No tag or `latest` is medium (the
/// newest push each build), a tag alone is low (a tag can be pushed again). `img:tag@sha256:…` is
/// pinned; `host:5000/img` has no tag.
fn pin(image: &str, here: At, out: &mut Results) {
    if image.eq_ignore_ascii_case("scratch") {
        return;
    }
    if let Some((severity, message)) = unpinned(image) {
        out.add(here, "unpinned-image", severity, ("image", image), message);
    }
}

/// The severity and message for an image not pinned by `@sha256:` digest, or `None` when it is
/// pinned. Shared with the Kubernetes rules.
pub(super) fn unpinned(image: &str) -> Option<(&'static str, &'static str)> {
    let lower = image.to_ascii_lowercase();
    if let Some((_, digest)) = lower.split_once("@sha256:") {
        if digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
    }
    let name = lower.split('@').next().unwrap_or("");
    let last = name.rsplit('/').next().unwrap_or(name);
    Some(match last.split_once(':').map(|(_, t)| t) {
        None | Some("latest") => ("medium", messages::IMAGE_LATEST),
        Some(_) => ("low", messages::IMAGE_TAG),
    })
}

/// `ssh-port` (low): `EXPOSE` of port 22, alone or in a range (compared by its ends).
fn expose(file: &File, ins: &Instruction, here: At, scope: &Scope, out: &mut Results) {
    for raw in super::dockerfile::raw_words(&ins.args, file.escape, here.budget) {
        let Some(port) = expand(&raw, &|k| scope.get(k), file.escape, here.budget) else {
            out.unchecked(here, &raw, messages::UNKNOWN_PORT);
            continue;
        };
        let number = port.split('/').next().unwrap_or("");
        let (low, high) = number.split_once('-').unwrap_or((number, number));
        if let (Ok(low), Ok(high)) = (low.parse::<u64>(), high.parse::<u64>()) {
            if low <= 22 && 22 <= high {
                return out.add(here, "ssh-port", "low", ("port", &port), messages::SSH_PORT);
            }
        }
    }
}

/// Stages nothing else is built on or copies from: what a build can end at (`--target`).
fn leaves(file: &File) -> Vec<usize> {
    let mut used = vec![false; file.stages.len()];
    for stage in &file.stages {
        if let Base::Stage(p) = stage.parent {
            used[p] = true;
        }
    }
    for ins in &file.instructions {
        let ins = ins.inner.as_deref().unwrap_or(ins);
        let mounts = ins
            .flags
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("mount"))
            .filter_map(|(_, v)| v.split(',').find_map(|o| o.strip_prefix("from=")));
        for from in ins.flag("from").into_iter().chain(mounts) {
            if let Some(s) = file.stage_named(from) {
                used[s] = true;
            }
        }
    }
    (0..file.stages.len()).filter(|&s| !used[s]).collect()
}

/// `root-user`: the user each stage a build can end at runs as. `USER root` or uid 0 is high; no
/// `USER` in the stage or the stages it is built on is medium (the base image's default user, root
/// for most images; a base tag holding `nonroot` is trusted). A stage other than the last is a
/// build target only with `--target`, so it is reported one level lower.
fn root_user(file: &File, ends: &[Scope], known: &[bool], budget: &Budget, out: &mut Results) {
    let last = file.stages.len() - 1;
    for s in leaves(file) {
        let lower = s != last;
        let here = |at| At {
            at,
            stage: s,
            budget,
        };
        if !known[s] {
            out.unchecked(
                here(file.stages[s].from),
                &file.stages[s].base,
                messages::UNKNOWN_IMAGE,
            );
            continue;
        }
        let Some((raw, at)) = &ends[s].user else {
            let mut root = s;
            while let Base::Stage(p) = file.stages[root].parent {
                root = p;
            }
            let base = &file.stages[root];
            if base
                .resolved
                .as_deref()
                .unwrap_or(&base.base)
                .to_ascii_lowercase()
                .contains("nonroot")
            {
                continue;
            }
            let severity = if lower { "low" } else { "medium" };
            out.add(
                here(file.stages[s].from),
                "root-user",
                severity,
                ("user", ""),
                messages::NO_USER,
            );
            continue;
        };
        let scope = &ends[s];
        let Some(user) = expand(raw, &|k| scope.get(k), file.escape, budget) else {
            out.unchecked(here(*at), raw, messages::UNKNOWN_USER);
            continue;
        };
        let name = user.split(':').next().unwrap_or("").trim();
        if name == "root" || name.parse::<u64>() == Ok(0) {
            let severity = if lower { "medium" } else { "high" };
            out.add(
                here(*at),
                "root-user",
                severity,
                ("user", &user),
                messages::ROOT_USER,
            );
        }
    }
}

/// How deep `sh -c` strings, `eval` arguments and substitutions are read again.
const MAX_NESTING: usize = 8;

/// A `RUN` finding before it is added: rule, severity and the shown value.
type RunFound = (&'static str, &'static str, String);

/// `pipe-to-shell`, `verification-disabled`, `sudo` and `unpinned-package` for one `RUN`. Shell form is read as POSIX
/// shell unless the stage's `SHELL` is another shell (PowerShell, `cmd`), whose words are read
/// plainly; a heredoc body is read only when the shell runs it as its script.
fn run(ins: &Instruction, here: At, scope: &Scope, out: &mut Results) {
    // Exec form runs its words directly; only shell form goes through `SHELL`.
    let posix = ins.exec.is_some()
        || scope
            .shell
            .as_ref()
            .and_then(|s| s.first())
            .is_none_or(|p| SHELLS.contains(&shell::program(p).as_str()));
    let parse = |script: &str| {
        if posix {
            shell::parse(script, here.budget)
        } else {
            shell::plain(script, here.budget)
        }
    };
    let mut pipelines = match &ins.exec {
        Some(words) => vec![vec![words.iter().map(|w| plain_word(w)).collect()]],
        None => parse(&ins.args),
    };
    let shell_reads_heredoc = posix
        && ins.exec.is_none()
        && match pipelines.first().and_then(|p| p.first()) {
            None => true,
            Some(command) => {
                let (rest, _) = shell::unwrap(command);
                rest.first()
                    .is_some_and(|w| SHELLS.contains(&shell::program(&w.text).as_str()))
                    && reads_stdin(rest)
            }
        };
    if shell_reads_heredoc {
        for body in ins.heredocs.iter().filter(|b| shell_script(b)) {
            pipelines.extend(parse(body));
        }
    }
    let mut found = BTreeSet::new();
    let mut unknown_install = None;
    // Variables exported earlier in this `RUN` (`export PIP_CONSTRAINT=/c.txt`).
    let mut exported: BTreeSet<String> = BTreeSet::new();
    for pipeline in &pipelines {
        visit(pipeline, 0, posix, here.budget, &mut |p| {
            pipeline_findings(p, here.budget, &mut found);
            if posix {
                for command in p {
                    let (rest, _) = shell::unwrap(command);
                    if rest
                        .first()
                        .is_some_and(|w| matches!(w.text.as_str(), "export" | "declare"))
                    {
                        exported.extend(
                            rest[1..]
                                .iter()
                                .filter_map(|w| shell::assignment(&w.text))
                                .filter(|(_, value)| !value.is_empty())
                                .map(|(name, _)| name.to_string()),
                        );
                    }
                    let set = |name: &str| {
                        exported.contains(name)
                            || scope
                                .get(name)
                                .is_some_and(|value| value.is_none_or(|v| !v.is_empty()))
                    };
                    match pinning::check(command, &set) {
                        Some(pinning::Pinning::Unpinned(shown)) => {
                            found.insert(("unpinned-package", "low", shown));
                        }
                        Some(pinning::Pinning::Unknown(shown, reason)) => {
                            unknown_install.get_or_insert((shown, reason));
                        }
                        None => {}
                    }
                }
            }
        });
    }
    if let Some((shown, reason)) = unknown_install {
        out.unchecked(here, &shown, reason);
    }
    found.extend(download_then_run(&pipelines));
    for (rule, severity, value) in found {
        let message = match rule {
            "pipe-to-shell" if value.ends_with(" then run") => messages::DOWNLOAD_RUN,
            "pipe-to-shell" => messages::PIPE_TO_SHELL,
            "sudo" => messages::SUDO,
            "unpinned-package" => messages::UNPINNED_PACKAGE,
            _ => messages::VERIFICATION,
        };
        out.add(here, rule, severity, ("command", &value), message);
    }
}

/// Whether a heredoc body is a shell script: no `#!` line, or one naming a shell.
fn shell_script(body: &str) -> bool {
    let Some(line) = body.lines().next().and_then(|l| l.strip_prefix("#!")) else {
        return true;
    };
    let mut words = line.split_whitespace().map(shell::program);
    let first = words.next().unwrap_or_default();
    let program = if first == "env" {
        words.find(|w| !w.starts_with('-')).unwrap_or_default()
    } else {
        first
    };
    SHELLS.contains(&program.as_str())
}

fn plain_word(text: &str) -> Word {
    Word::plain(text.to_string())
}

/// Calls `f` on the pipeline and, for POSIX shell, on every pipeline inside it: substitutions,
/// `sh -c` strings and `eval` arguments, up to `MAX_NESTING` deep.
fn visit(
    pipeline: &Pipeline,
    depth: usize,
    posix: bool,
    budget: &Budget,
    f: &mut dyn FnMut(&Pipeline),
) {
    // Deeper scripts are not read, so the file is unknown rather than clean.
    if depth > MAX_NESTING {
        budget.spend(u64::MAX);
    }
    if budget.spent() {
        return;
    }
    f(pipeline);
    if !posix {
        return;
    }
    for command in pipeline {
        let mut scripts: Vec<&str> = command
            .iter()
            .flat_map(|w| w.subs.iter().map(String::as_str))
            .collect();
        let (rest, _) = shell::unwrap(command);
        scripts.extend(inline_code(rest));
        let eval = rest
            .first()
            .is_some_and(|w| shell::program(&w.text) == "eval")
            .then(|| {
                rest[1..]
                    .iter()
                    .map(|w| w.text.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            });
        scripts.extend(eval.as_deref());
        for script in scripts {
            for inner in shell::parse(script, budget) {
                visit(&inner, depth + 1, posix, budget, f);
            }
        }
    }
}

const SHELLS: [&str; 7] = ["sh", "bash", "dash", "zsh", "ash", "ksh", "mksh"];
const INTERPRETERS: [&str; 5] = ["perl", "ruby", "node", "php", "iex"];
const DOWNLOADERS: [&str; 7] = [
    "curl",
    "wget",
    "fetch",
    "iwr",
    "irm",
    "invoke-webrequest",
    "invoke-restmethod",
];

/// The name shown for a program that runs code it is given, if it is one.
fn interpreter(program: &str) -> Option<&'static str> {
    if program.starts_with("python") {
        return Some("python");
    }
    if program == "invoke-expression" {
        return Some("iex");
    }
    SHELLS
        .into_iter()
        .chain(INTERPRETERS)
        .find(|&p| p == program)
}

/// The code string a shell runs with `-c` (`sh -c CODE`, `bash -ec CODE`), or `su` and `runuser`
/// run with `-c`/`--command` (`su app -c CODE`).
fn inline_code(command: &[Word]) -> Option<&str> {
    let program = shell::program(&command.first()?.text);
    if matches!(program.as_str(), "su" | "runuser") {
        return su_code(&command[1..]);
    }
    if !SHELLS.contains(&program.as_str()) {
        return None;
    }
    let mut words = command[1..].iter().map(|w| w.text.as_str());
    while let Some(word) = words.next() {
        if word.starts_with("--") {
            continue;
        }
        let cluster = word.strip_prefix(['-', '+'])?;
        // `o` takes the next word as an option name (`-euxo pipefail`).
        if cluster.contains('o') {
            words.next();
        }
        if word.starts_with('-') && cluster.contains('c') {
            return words.next();
        }
    }
    None
}

/// The `-c CODE`, `--command CODE` or `--command=CODE` of `su` or `runuser`.
fn su_code(args: &[Word]) -> Option<&str> {
    let mut words = args.iter().map(|w| w.text.as_str());
    while let Some(word) = words.next() {
        if let Some(code) = word.strip_prefix("--command=") {
            return Some(code);
        }
        if word == "--command" {
            return words.next();
        }
        if word == "--" {
            return None;
        }
        let Some(cluster) = word.strip_prefix('-').filter(|c| !c.starts_with('-')) else {
            continue;
        };
        // `-s SHELL`, `-g GROUP`, `-G GROUP` and `-w LIST` take the next word.
        if let Some(at) = cluster.find('c') {
            let tail = &cluster[at + 1..];
            return if tail.is_empty() {
                words.next()
            } else {
                Some(tail)
            };
        }
        if cluster.ends_with(['s', 'g', 'G', 'w']) {
            words.next();
        }
    }
    None
}

/// Whether a `-c` code string is a lone interpreter reading its code from standard input
/// (`su -c sh`, `bash -c "sudo bash"`), so a download piped into the command is run.
fn code_reads_stdin(code: &str, budget: &Budget) -> bool {
    let pipelines = shell::parse(code, budget);
    let [pipeline] = pipelines.as_slice() else {
        return false;
    };
    let [command] = pipeline.as_slice() else {
        return false;
    };
    let (rest, _) = shell::unwrap(command);
    rest.first()
        .is_some_and(|w| interpreter(&shell::program(&w.text)).is_some())
        && reads_stdin(rest)
}

/// Whether an interpreter command reads its code from standard input: no `-c`/`-e` code
/// argument and no script file operand (or the operand `-`).
fn reads_stdin(command: &[Word]) -> bool {
    let program = shell::program(&command[0].text);
    if matches!(program.as_str(), "iex" | "invoke-expression") {
        return command.len() == 1;
    }
    let is_shell = SHELLS.contains(&program.as_str());
    let (code_flags, value_flags): (&[char], &[&str]) = if is_shell {
        (&['c'], &["-o", "+o"])
    } else if program.starts_with("python") {
        (&['c', 'm'], &["-W", "-X"])
    } else {
        (&['e', 'E', 'p'], &[])
    };
    let mut words = command[1..].iter().map(|w| w.text.as_str());
    while let Some(word) = words.next() {
        if word == "-"
            || word == "--"
            || (is_shell && word.starts_with('-') && !word.starts_with("--") && word.contains('s'))
        {
            return true;
        }
        if value_flags.contains(&word) {
            words.next();
            continue;
        }
        if word.starts_with("--") {
            if matches!(word, "--eval" | "--print" | "--command") {
                return false;
            }
            continue;
        }
        if let Some(cluster) = word.strip_prefix('-') {
            if cluster.chars().any(|c| code_flags.contains(&c)) {
                return false;
            }
            if is_shell && cluster.contains('o') {
                words.next();
            }
            continue;
        }
        return false;
    }
    true
}

/// `high` when a download uses plain `http`, which anyone on the path can change, else `medium`.
fn fetch_severity<'a>(mut words: impl Iterator<Item = &'a str>) -> &'static str {
    if words.any(|w| {
        w.get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
    }) {
        "high"
    } else {
        "medium"
    }
}

/// The downloader a command runs and the severity of running what it fetches.
fn download(command: &[Word]) -> Option<(&'static str, &'static str)> {
    let (rest, _) = shell::unwrap(command);
    let program = shell::program(&rest.first()?.text);
    let name = DOWNLOADERS.into_iter().find(|&d| d == program)?;
    Some((
        name,
        fetch_severity(rest[1..].iter().map(|w| w.text.as_str())),
    ))
}

/// The download a script (from a substitution) makes, if any.
fn script_download(script: &str, budget: &Budget) -> Option<(&'static str, &'static str)> {
    shell::parse(script, budget)
        .iter()
        .flatten()
        .find_map(|c| download(c))
}

/// The findings of one pipeline, added to `found`.
fn pipeline_findings(pipeline: &Pipeline, budget: &Budget, found: &mut BTreeSet<RunFound>) {
    let mut fetched = None;
    let mut piped_code = false;
    for command in pipeline {
        let (rest, assigns) = shell::unwrap(command);
        if command[..command.len() - rest.len()]
            .iter()
            .any(|w| shell::program(&w.text) == "sudo")
        {
            found.insert(("sudo", "low", "sudo".to_string()));
        }
        let Some(first) = rest.first() else {
            insecure_variables(assigns, found);
            continue;
        };
        let program = shell::program(&first.text);
        let args: Vec<&str> = rest[1..].iter().map(|w| w.text.as_str()).collect();
        if program == "export" {
            insecure_variables(args.iter().filter_map(|a| shell::assignment(a)), found);
        }
        insecure_variables(assigns, found);
        if let Some(shown) = insecure_command(&program, &args) {
            found.insert(("verification-disabled", "medium", shown));
        }
        let fed_download = |words: &[Word], process: bool| {
            words
                .iter()
                .filter(|w| w.process || !process)
                .flat_map(|w| &w.subs)
                .find_map(|s| script_download(s, budget))
        };
        let code = inline_code(rest);
        let runner = match program.as_str() {
            "eval" => Some("eval"),
            "source" | "." => Some("source"),
            "su" | "runuser" if code.is_some() => Some("su"),
            p => interpreter(p),
        };
        if let Some(runner) = runner {
            let reads = (interpreter(&program).is_some() && reads_stdin(rest))
                || code.is_some_and(|c| code_reads_stdin(c, budget));
            let piped = fetched.filter(|_| reads);
            let inline = code.and_then(|_| fed_download(rest, false));
            let sourced = matches!(runner, "eval" | "source")
                .then(|| fed_download(&rest[1..], false))
                .flatten();
            let fed = fed_download(&rest[1..], true);
            if let Some((from, severity)) = piped.or(inline).or(sourced).or(fed) {
                piped_code = true;
                found.insert(("pipe-to-shell", severity, format!("{from} | {runner}")));
            }
        }
        fetched = fetched.or(download(command));
    }
    // PowerShell's `iex ((New-Object Net.WebClient).DownloadString(URL))` and `iex (iwr URL)`.
    let words: Vec<String> = pipeline
        .iter()
        .flatten()
        .map(|w| w.text.trim_matches(['(', ')', '&']).to_ascii_lowercase())
        .collect();
    let iex = words.iter().any(|w| w == "iex" || w == "invoke-expression");
    let fetch = words
        .iter()
        .any(|w| w.contains("downloadstring") || DOWNLOADERS[3..].contains(&w.as_str()));
    if iex && fetch && !piped_code {
        let severity = fetch_severity(words.iter().map(|w| w.trim_matches(['"', '\''])));
        found.insert(("pipe-to-shell", severity, "download | iex".to_string()));
    }
}

fn insecure_variables<'a>(
    pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
    found: &mut BTreeSet<RunFound>,
) {
    for (name, value) in pairs {
        if let Some(name) = insecure_variable(name, value) {
            found.insert(("verification-disabled", "medium", name));
        }
    }
}

/// A file saved by a downloader and run later in the same `RUN` (`curl -o i.sh URL && sh i.sh`,
/// `curl URL > i.sh`, `curl URL | tee i.sh`) with nothing checking a checksum or signature first.
fn download_then_run(pipelines: &[Pipeline]) -> Option<RunFound> {
    let mut saved: HashMap<&str, (&'static str, &'static str)> = HashMap::new();
    for pipeline in pipelines {
        // A download written to standard output, and so to the rest of the pipeline.
        let mut streamed = None;
        for command in pipeline {
            let (rest, _) = shell::unwrap(command);
            let Some(first) = rest.first() else { continue };
            let program = shell::program(&first.text);
            let args: Vec<&str> = rest[1..].iter().map(|w| w.text.as_str()).collect();
            if verifies(&program, &args) {
                return None;
            }
            let stdout = command[0].stdout.as_deref();
            if let Some(fetch @ (from, _)) = download(command) {
                match saved_file(from, &args) {
                    Some(file) => {
                        saved.insert(base_name(file), fetch);
                    }
                    None => match stdout {
                        Some(file) => {
                            saved.insert(base_name(file), fetch);
                        }
                        None => streamed = Some(fetch),
                    },
                }
                continue;
            }
            if let Some(fetch) = streamed {
                let mut files: Vec<&str> = stdout.into_iter().collect();
                if program == "tee" {
                    files.extend(args.iter().filter(|a| !a.starts_with('-')));
                }
                for file in files {
                    saved.insert(base_name(file), fetch);
                }
                if stdout.is_some() {
                    streamed = None;
                }
            }
            if let Some(found) = run_saved(&saved, &program, first, &args) {
                return Some(found);
            }
        }
    }
    None
}

/// The finding when a command runs a saved download: as a program or as an interpreter's script.
fn run_saved(
    saved: &HashMap<&str, (&'static str, &'static str)>,
    program: &str,
    first: &Word,
    args: &[&str],
) -> Option<RunFound> {
    let target = match interpreter(program) {
        Some(_) => args.iter().find(|a| !a.starts_with('-')).copied(),
        None => Some(first.text.as_str()),
    };
    let &(from, severity) = target.and_then(|t| saved.get(base_name(t)))?;
    Some(("pipe-to-shell", severity, format!("{from} then run")))
}

fn base_name(path: &str) -> &str {
    let path = path.split(['?', '#']).next().unwrap_or(path);
    path.rsplit('/').next().unwrap_or(path)
}

/// The file a `curl` or `wget` command saves to (`-o FILE`, `-O` with the URL's name, wget's
/// default), or `None` for standard output.
fn saved_file<'a>(from: &str, args: &[&'a str]) -> Option<&'a str> {
    let url = || args.iter().rfind(|a| a.contains("://")).copied();
    let named = |file: &'a str| (file != "-").then_some(file);
    let (curl, wget) = (from == "curl", from == "wget");
    let mut words = args.iter().copied();
    while let Some(word) = words.next() {
        if (curl && word == "--output") || (wget && word == "--output-document") {
            return words.next().and_then(named);
        }
        if curl && word == "--remote-name" {
            return url();
        }
        let long = word
            .strip_prefix("--output=")
            .filter(|_| curl)
            .or(word.strip_prefix("--output-document=").filter(|_| wget));
        if let Some(file) = long {
            return named(file);
        }
        let Some(cluster) = word.strip_prefix('-').filter(|c| !c.starts_with('-')) else {
            continue;
        };
        let flag = if curl { 'o' } else { 'O' };
        if let Some(at) = cluster.find(flag) {
            let tail = &cluster[at + 1..];
            return if tail.is_empty() {
                words.next().and_then(named)
            } else {
                named(tail)
            };
        }
        if curl && cluster.contains('O') {
            return url();
        }
    }
    if wget {
        url()
    } else {
        None
    }
}

/// Whether a command checks a download's checksum or signature.
fn verifies(program: &str, args: &[&str]) -> bool {
    let has = |flags: &[&str]| args.iter().any(|a| flags.contains(a));
    match program {
        "sha256sum" | "sha512sum" | "sha384sum" | "sha1sum" | "shasum" | "b2sum" => {
            has(&["-c", "--check"])
        }
        "gpg" | "gpg2" => has(&["--verify"]),
        "gpgv" | "gpgv2" => true,
        "cosign" => args.first().is_some_and(|a| a.starts_with("verify")),
        "minisign" | "signify" => has(&["-V"]),
        _ => false,
    }
}

fn falsy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

/// The name of a variable setting that turns off TLS or signature checks. Only the name is
/// shown: a value such as `PIP_TRUSTED_HOST` can name a private host.
fn insecure_variable(name: &str, value: &str) -> Option<String> {
    let upper = name.to_ascii_uppercase();
    let value = value.trim();
    let bad = match upper.as_str() {
        "NODE_TLS_REJECT_UNAUTHORIZED" | "PYTHONHTTPSVERIFY" => value == "0",
        "NPM_CONFIG_STRICT_SSL" => falsy(value),
        "GIT_SSL_NO_VERIFY" => !value.is_empty() && !falsy(value),
        "PIP_TRUSTED_HOST" | "GOINSECURE" => !value.is_empty(),
        "GOSUMDB" => value.eq_ignore_ascii_case("off"),
        "GOFLAGS" => value.split_whitespace().any(|f| f == "-insecure"),
        _ => false,
    };
    bad.then_some(upper)
}

/// curl's short options that take a value, which ends the option cluster.
const CURL_VALUE_OPTIONS: &str = "AbcCdDeEFhHKmoPQrtTuUwxXyYz";

/// Repository settings that turn off signature or TLS checks, written by any command
/// (`echo 'gpgcheck=0' >> x.repo`).
const REPO_SETTINGS: [&str; 8] = [
    "[trusted=yes]",
    "trusted=yes]",
    "[allow-insecure=yes]",
    "gpgcheck=0",
    "gpgcheck=false",
    "sslverify=0",
    "sslverify=false",
    "sslverify=no",
];

/// A repository setting in `text`, except `trusted=yes` on a local `file:` source.
fn repo_setting(text: &str) -> Option<&'static str> {
    REPO_SETTINGS.into_iter().find(|needle| {
        text.match_indices(needle).any(|(at, _)| {
            !needle.contains("trusted=yes")
                || !text[at + needle.len()..].trim_start().starts_with("file:")
        })
    })
}

/// A command that turns off TLS or signature checks, shown as the program and its flag.
fn insecure_command(program: &str, args: &[&str]) -> Option<String> {
    if matches!(program, "grep" | "egrep" | "fgrep" | "rg") {
        return None;
    }
    let lower: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
    // `sed` writes only its replacement text (`s/gpgcheck=0/gpgcheck=1/` turns checks on).
    let written = if program == "sed" {
        lower
            .iter()
            .filter_map(|a| {
                let delim = a.strip_prefix('s')?.chars().next()?;
                a.split(delim).nth(2)
            })
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        lower.join(" ")
    };
    let has = |flags: &[&'static str]| {
        flags.iter().copied().find(|f| {
            lower.iter().any(|a| {
                a.strip_prefix(f)
                    .is_some_and(|r| r.is_empty() || r.starts_with('='))
            })
        })
    };
    let python_pip =
        program.starts_with("python") && lower.windows(2).any(|w| w[0] == "-m" && w[1] == "pip");
    let off = |key: fn(&str) -> bool| {
        lower.iter().enumerate().any(|(i, a)| {
            let a = a.trim_start_matches("--");
            a.split_once('=').is_some_and(|(k, v)| key(k) && falsy(v))
                || (key(a) && lower.get(i + 1).is_some_and(|v| falsy(v)))
        })
    };
    let (shown, flag) = match program {
        "curl" => {
            let k = lower.iter().any(|a| {
                a == "--insecure"
                    || a.strip_prefix('-').is_some_and(|c| {
                        !c.starts_with('-')
                            && c.chars().all(|ch| ch.is_ascii_alphanumeric())
                            && c.chars()
                                .take_while(|ch| !CURL_VALUE_OPTIONS.contains(*ch))
                                .any(|ch| ch == 'k')
                    })
            });
            ("curl", k.then_some("--insecure"))
        }
        "wget" => ("wget", has(&["--no-check-certificate"])),
        "apk" => {
            let operands: Vec<&String> = lower.iter().filter(|a| !a.starts_with('-')).collect();
            // `apk index` only lists local package files (signed next with `abuild-sign`).
            let local = operands.first().is_some_and(|o| *o == "index")
                || (operands.len() > 1
                    && operands[0] == "add"
                    && operands[1..].iter().all(|a| a.ends_with(".apk")));
            ("apk", has(&["--allow-untrusted"]).filter(|_| !local))
        }
        "apt" | "apt-get" | "aptitude" => {
            let option = [
                "allowunauthenticated=true",
                "allowinsecurerepositories=true",
                "verify-peer=false",
                "verify-host=false",
            ]
            .into_iter()
            .find(|n| lower.iter().any(|a| a.contains(n)));
            let flag = has(&[
                "--allow-unauthenticated",
                "--force-yes",
                "--allow-insecure-repositories",
            ]);
            ("apt-get", flag.or(option))
        }
        "yum" | "dnf" | "tdnf" | "microdnf" | "yum-config-manager" | "dnf-config-manager" => {
            ("yum", has(&["--nogpgcheck"]))
        }
        "rpm" => (
            "rpm",
            has(&[
                "--nosignature",
                "--nodigest",
                "--noverify",
                "--nofiledigest",
            ]),
        ),
        "zypper" => ("zypper", has(&["--no-gpg-checks"])),
        "git" => (
            "git",
            off(|k| k.ends_with("sslverify")).then_some("sslverify=false"),
        ),
        "npm" | "yarn" | "pnpm" => (
            "npm",
            off(|k| matches!(k, "strict-ssl" | "enablestrictssl")).then_some("strict-ssl=false"),
        ),
        _ if program.starts_with("pip") || program == "uv" || python_pip => {
            let trusted = lower
                .iter()
                .any(|a| a.starts_with("--trusted-host") || a.ends_with(".trusted-host"));
            ("pip", trusted.then_some("--trusted-host"))
        }
        _ => ("", None),
    };
    match flag {
        Some(flag) => Some(format!("{shown} {flag}")),
        None => repo_setting(&written).map(str::to_string),
    }
}

/// Finding messages. Plain text; values are shown beside them, never inside.
mod messages {
    pub const EXEC_FORM: &str = "This bracket list is not a valid JSON array of strings, so Docker runs it as a shell command (/bin/sh -c with the brackets and commas included), which fails or runs the wrong thing. Quote every element with double quotes: CMD [\"python\", \"app.py\"].";
    pub const EXEC_FORM_NOT_STRINGS: &str = "This list has an item that is not in double quotes (such as a bare number), so Docker refuses to build the image. Put every item in double quotes: CMD [\"sleep\", \"10\"].";
    pub const UNPINNED_PACKAGE: &str = "This install command does not pin package versions, so every build can quietly get a different version, which can break the image or bring in a change nobody checked. Pin each package to a version, for example curl=7.88.1-10 (apt-get, apk), curl-7.88.1 (yum, dnf), requests==2.32.3 (pip), express@4.21.2 (npm) or -v 2.5.0 (gem).";
    pub const ROOT_USER: &str =
        "The container runs as root. Add a USER instruction with a non-root user or uid.";
    pub const NO_USER: &str = "No USER is set, so the container runs as the base image's default user (root for most images). Add a USER instruction with a non-root user or uid.";
    pub const UNKNOWN_USER: &str = "user set by a build argument or variable with no default";
    pub const UNKNOWN_IMAGE: &str = "image set by a build argument with no default";
    pub const UNKNOWN_PORT: &str = "port set by a build argument with no default";
    pub const UNKNOWN_SOURCE: &str = "source set by a build argument or variable with no default";
    pub const FROM_VARIABLE: &str = "--from uses a variable, which BuildKit does not expand";
    pub const TOKEN: &str = "A secret token is written in this instruction. Remove it from the Dockerfile and pass secrets at build time with RUN --mount=type=secret or at runtime.";
    pub const SECRET_VALUE: &str = "A secret-like variable is set here and kept in the image. Pass build secrets with RUN --mount=type=secret or provide them at runtime instead.";
    pub const SECRET_ARG: &str = "A secret-like build argument is kept in the image history when used. Pass build secrets with RUN --mount=type=secret instead.";
    pub const REMOTE_URL: &str = "ADD of a remote URL without --checksum can pull different content on each build. Add --checksum=sha256:... or verify the file after downloading it.";
    pub const REMOTE_GIT: &str = "ADD of a git repository is not pinned to a commit, so its content can change. Pin it to a full 40-character commit SHA after # or pass --checksum.";
    pub const ADD_LOCAL: &str = "ADD is used for local files that are not tar archives. Use COPY instead to avoid ADD's extra unpacking and remote fetch behaviour.";
    pub const IMAGE_LATEST: &str = "Image has no tag or uses the latest tag, so each build can pull a different image. Pin it by @sha256: digest.";
    pub const IMAGE_TAG: &str = "Image tag is not pinned by @sha256: digest, and a tag can be pushed again. Pin it with image:tag@sha256:...";
    pub const PIPE_TO_SHELL: &str = "Downloaded code is run straight from the network with no checksum or signature check. Save it to a file, check its checksum or signature, then run it.";
    pub const DOWNLOAD_RUN: &str = "A downloaded file is run in the same RUN with no checksum or signature check. Check it with sha256sum -c or gpg --verify before running it.";
    pub const VERIFICATION: &str = "TLS or signature checks are turned off, so anyone on the network path can change downloaded content. Remove this setting and fix the certificate or key instead.";
    pub const SUDO: &str = "sudo is used in RUN. Switch users with a USER instruction instead, because RUN already runs as the current USER.";
    pub const SSH_PORT: &str = "Port 22 (SSH) is exposed. Remove EXPOSE 22 and use container exec or another access path instead.";
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::iac::dockerfile::parse;

    fn rules(text: &str) -> Vec<(String, String, u64)> {
        let budget = Budget::new(1 << 24);
        let file = parse(text, &budget).unwrap();
        check(&file, &budget)
            .found
            .into_iter()
            .map(|f| {
                (
                    f.rule.to_string(),
                    f.severity.to_string(),
                    file.instructions[f.at].line,
                )
            })
            .collect()
    }

    fn pinned(rest: &str) -> String {
        format!("FROM alpine@sha256:{}\n{rest}", "0".repeat(64))
    }

    fn run_rules(rest: &str) -> Vec<(String, String, String)> {
        let budget = Budget::new(1 << 24);
        let file = parse(&pinned(&format!("USER app\n{rest}")), &budget).unwrap();
        check(&file, &budget)
            .found
            .into_iter()
            .map(|f| (f.rule.to_string(), f.severity.to_string(), f.value))
            .collect()
    }

    fn shown(rest: &str) -> Vec<String> {
        run_rules(rest).into_iter().map(|f| f.2).collect()
    }

    #[test]
    fn pipe_to_shell_follows_pipes_substitutions_wrappers_and_run_scripts() {
        assert_eq!(
            run_rules("RUN curl -fsSL https://x/i.sh | sudo -E bash -s -- x\n"),
            [
                (
                    "pipe-to-shell".into(),
                    "medium".into(),
                    "curl | bash".into()
                ),
                ("sudo".into(), "low".into(), "sudo".into()),
            ]
        );
        assert_eq!(
            run_rules("RUN wget -qO- http://x/i | tee l | sh\n"),
            [("pipe-to-shell".into(), "high".into(), "wget | sh".into())]
        );
        for run in [
            "RUN curl https://x | python3 -\n",
            "RUN sh -c \"$(curl -fsSL https://x)\"\n",
            "RUN eval \"$(wget -qO- https://x)\"\n",
            "RUN bash <(curl -s https://x)\n",
            "RUN bash <<< \"$(curl https://x)\"\n",
            "RUN [\"sh\", \"-c\", \"cd / && curl https://x | sh\"]\n",
            "RUN <<EOF\nset -e\ncurl https://x | sh\nEOF\n",
            "RUN bash -e <<EOF\nc\"ur\"l https://x | s\\h\nEOF\n",
            "RUN curl -fsSLo /tmp/i.sh https://x/i.sh && sh /tmp/i.sh\n",
            "RUN wget https://x/get.sh?v=1 && chmod +x get.sh && ./get.sh\n",
            "SHELL [\"powershell\", \"-Command\"]\nRUN iex ((New-Object Net.WebClient).DownloadString('https://x/i.ps1'))\n",
            "SHELL [\"pwsh\", \"-Command\"]\nRUN iwr https://x/i.ps1 -UseBasicParsing | iex\n",
            "SHELL [\"cmd\", \"/S\", \"/C\"]\nRUN [\"sh\", \"-c\", \"curl https://x | sh\"]\n",
            "RUN if [ -n \"$X\" ]; then curl https://x | sh; fi\n",
            "RUN for v in 1 2; do curl https://x | bash; done\n",
            "RUN while true; do curl https://x | sh; break; done\n",
            "RUN [\"bash\", \"-euxo\", \"pipefail\", \"-c\", \"curl https://x | sh\"]\n",
            "RUN bash -eo pipefail -c 'curl https://x | sh'\n",
            "RUN curl https://x | bash -eo pipefail\n",
        ] {
            assert_eq!(
                run_rules(run).iter().filter(|f| f.0 == "pipe-to-shell").count(),
                1,
                "{run}"
            );
        }
        for run in [
            "RUN curl https://x | python3 -c 'import json, sys; json.load(sys.stdin)'\n",
            "RUN curl https://x | python3 check.py\n",
            "RUN cat <<EOF >/i.sh\ncurl https://x | sh\nEOF\n",
            "RUN python3 <<EOF\ncurl https://x | sh\nEOF\n",
            "RUN <<EOF\n#!/usr/bin/env python3\ncurl https://x | sh\nEOF\n",
            "RUN curl -o i.sh https://x/i.sh && echo \"abc  i.sh\" | sha256sum -c - && sh i.sh\n",
            "RUN echo 'curl https://x | sh' >/notes\n",
        ] {
            assert!(run_rules(run).is_empty(), "{run}");
        }
    }

    #[test]
    fn pipe_to_shell_follows_redirects_tee_and_more_wrappers() {
        for run in [
            "RUN curl -fsSL https://x/i.sh > /tmp/i.sh && sh /tmp/i.sh\n",
            "RUN curl -fsSL https://x/i.sh >i.sh && bash i.sh\n",
            "RUN wget -qO- https://x/i.sh 1>>i.sh; sh i.sh\n",
            "RUN curl https://x &> i.sh && chmod +x i.sh && ./i.sh\n",
            "RUN curl https://x | tee /tmp/i.sh >/dev/null && sh /tmp/i.sh\n",
            "RUN curl https://x | gunzip > i.sh && sh i.sh\n",
            "RUN timeout 60 sh -c \"$(curl -fsSL https://x)\"\n",
            "RUN timeout -s KILL 5m bash -c 'curl https://x | sh'\n",
            "RUN timeout 60 curl -fsSL https://x | sh\n",
            "RUN su app -c 'curl https://x | sh'\n",
            "RUN su -c \"$(curl -fsSL https://x)\" app\n",
            "RUN su - app --command='curl https://x | sh'\n",
            "RUN curl https://x | su app -c bash\n",
            "RUN env -S 'sh -c' 'curl https://x | sh'\n",
            "RUN curl https://x | env -S 'bash -e'\n",
            "RUN gosu app sh -c 'curl https://x | sh'\n",
        ] {
            assert_eq!(
                run_rules(run)
                    .iter()
                    .filter(|f| f.0 == "pipe-to-shell")
                    .count(),
                1,
                "{run}"
            );
        }
        for run in [
            "RUN curl -fsSL https://x/i.sh > i.sh && echo 'abc  i.sh' | sha256sum -c - && sh i.sh\n",
            "RUN curl https://x 2> err.log && sh err.log\n",
            "RUN curl https://x > data.json && sh run.sh\n",
            "RUN curl https://x | tee data.json | jq . && sh run.sh\n",
            "RUN su app -c 'echo hi'\n",
            "RUN timeout 60 sh -c 'make test'\n",
            "RUN env -S 'sh -c' 'make test'\n",
        ] {
            assert!(run_rules(run).is_empty(), "{run}");
        }
    }

    #[test]
    fn onbuild_settings_are_reported_once() {
        let digest = "0".repeat(64);
        let onbuild = format!(
            "FROM alpine@sha256:{digest} AS base\nUSER app\nONBUILD ENV GIT_SSL_NO_VERIFY=1\nFROM base\nFROM base\n"
        );
        assert_eq!(
            rules(&onbuild),
            [("verification-disabled".into(), "medium".into(), 3)]
        );
    }

    #[test]
    fn verification_disabled_reads_shell_words_and_settings() {
        for (run, value) in [
            ("RUN curl -fsSLk https://x -o f", "curl --insecure"),
            (
                "RUN find . | xargs -n1 c'url' --insecure",
                "curl --insecure",
            ),
            (
                "RUN wget --no-check-certificate https://x",
                "wget --no-check-certificate",
            ),
            (
                "RUN python3 -m pip install --trusted-host=pypi.internal x==1",
                "pip --trusted-host",
            ),
            (
                "RUN git -c http.https://bob:pw@git.example.test/.sslVerify=false clone x",
                "git sslverify=false",
            ),
            (
                "RUN npm config set strict-ssl false",
                "npm strict-ssl=false",
            ),
            (
                "RUN echo \"deb [trusted=yes] http://x ./\" >>/etc/apt/sources.list",
                "[trusted=yes]",
            ),
            (
                "RUN sed -i 's/gpgcheck=1/gpgcheck=0/' /etc/yum.conf",
                "gpgcheck=0",
            ),
            (
                "RUN apk add --allow-untrusted foo=1",
                "apk --allow-untrusted",
            ),
            (
                "RUN NODE_TLS_REJECT_UNAUTHORIZED=0 npm ci",
                "NODE_TLS_REJECT_UNAUTHORIZED",
            ),
            (
                "RUN export GIT_SSL_NO_VERIFY=1 && git clone x",
                "GIT_SSL_NO_VERIFY",
            ),
            ("ENV PIP_TRUSTED_HOST=pypi.internal", "PIP_TRUSTED_HOST"),
            ("ARG GOSUMDB=off", "GOSUMDB"),
        ] {
            assert_eq!(shown(&format!("{run}\n")), [value], "{run}");
        }
        for run in [
            "RUN curl -fsSo k https://x",
            "RUN echo \"deb [trusted=yes] file:/repo ./\" >>/etc/apt/sources.list",
            "RUN sed -i 's/gpgcheck=0/gpgcheck=1/' /etc/yum.conf",
            "RUN apk add --allow-untrusted /tmp/a.apk /tmp/b.apk",
            "RUN su nobody -s /bin/sh -c \"apk index --allow-untrusted -o /p/APKINDEX.tar.gz /p/*.apk && abuild-sign /p/APKINDEX.tar.gz\"",
            "RUN GIT_SSL_NO_VERIFY=false git clone x",
            "RUN echo sudo",
            "RUN command -v sudo || true",
            "RUN grep -q gpgcheck=0 /etc/yum.conf || true",
        ] {
            assert!(run_rules(&format!("{run}\n")).is_empty(), "{run}");
        }
        assert_eq!(
            shown("RUN apt-get update; sudo apt-get install -y x=1 || (sudo true)\n"),
            ["sudo"]
        );
        assert_eq!(
            shown("RUN if true; then sudo x; else wget --no-check-certificate y; fi\n"),
            ["sudo", "wget --no-check-certificate"]
        );
    }

    #[test]
    fn global_args_ssh_sources_and_onbuild_are_reported_once() {
        let digest = "0".repeat(64);
        let global = format!("ARG DB_PASSWORD=x\nFROM alpine@sha256:{digest}\nUSER app\n");
        assert_eq!(
            rules(&global),
            [("hardcoded-secret".into(), "medium".into(), 1)]
        );
        assert_eq!(
            shown("ADD ssh://git@git.example/r.git /r\n"),
            ["ssh://git.example/r.git"]
        );
        let key = ["AKIA", "Q3EGRVLHJ2XZ4K7M"].concat();
        let onbuild = format!(
            "FROM alpine@sha256:{digest} AS base\nUSER app\nONBUILD RUN curl https://x | sh && echo {key}\nONBUILD RUN wget -qO- https://x | sh\nFROM base\nFROM base\n"
        );
        assert_eq!(
            rules(&onbuild),
            [
                ("pipe-to-shell".into(), "medium".into(), 4),
                ("hardcoded-secret".into(), "high".into(), 3),
            ]
        );
    }

    #[test]
    fn root_user_checks_each_build_target_and_its_parents() {
        assert_eq!(
            rules(&pinned("USER 00:0\n")),
            [("root-user".into(), "high".into(), 2)]
        );
        assert!(rules(&pinned("USER app\n")).is_empty());
        // A builder stage's USER does not change the final stage; a builder copied from is not a target.
        let two = format!(
            "{}FROM alpine@sha256:{} AS b\nCOPY --from=0 /a /a\n",
            pinned("USER app\n"),
            "1".repeat(64)
        );
        assert_eq!(rules(&two), [("root-user".into(), "medium".into(), 3)]);
        // A stage built on another inherits its USER, and a parent's ONBUILD USER runs in it.
        let parent = format!(
            "FROM alpine@sha256:{} AS base\nUSER app\nFROM base\nRUN make\n",
            "0".repeat(64)
        );
        assert!(rules(&parent).is_empty());
        let onbuild = format!(
            "FROM alpine@sha256:{} AS base\nONBUILD USER app\nFROM base\n",
            "0".repeat(64)
        );
        assert!(rules(&onbuild).is_empty());
        assert!(rules(&format!(
            "FROM gcr.io/distroless/static:nonroot@sha256:{}\n",
            "0".repeat(64)
        ))
        .is_empty());
        // An unknown parent is unchecked, never reported.
        let budget = Budget::new(1 << 20);
        let file = parse("FROM build-${TARGETARCH}\n", &budget).unwrap();
        let results = check(&file, &budget);
        assert!(results.found.is_empty() && !results.unchecked.is_empty());
    }

    #[test]
    fn secret_names_and_tokens() {
        let token = pinned(&format!(
            "USER app\nRUN aws configure set aws_access_key_id {}\n",
            ["AKIA", "Q3EGRVLHJ2XZ4K7M"].concat()
        ));
        assert_eq!(
            rules(&token),
            [("hardcoded-secret".into(), "high".into(), 3)]
        );
        let names = pinned("USER app\nENV DB_PASSWORD=hunter2 PASSWORD_FILE=/run/p GPG_KEY=ABC ACCESS_TOKEN_EXPIRE_MINUTES=30 SECRET_KEY_BASE=1\nARG NPM_TOKEN\nARG apiKey=x\n");
        assert_eq!(
            rules(&names),
            [
                ("hardcoded-secret".into(), "medium".into(), 3),
                ("hardcoded-secret".into(), "low".into(), 4),
                ("hardcoded-secret".into(), "medium".into(), 5),
            ]
        );
        let budget = Budget::new(1 << 20);
        let file = parse(&pinned("USER app\nENV DB_PASSWORD=hunter2\n"), &budget).unwrap();
        let found = check(&file, &budget).found;
        assert_eq!(
            (found[0].value.as_str(), found[0].id.as_str()),
            ("DB_PASSWORD", "DB_PASSWORD")
        );
    }

    #[test]
    fn add_images_and_ports() {
        let body = |b: &str| rules(&pinned(&format!("USER app\n{b}\n")));
        assert_eq!(body("ADD https://u:p@x/a.tgz?sig=1 /a")[0].0, "remote-add");
        assert!(body(&format!(
            "ADD --checksum=sha256:{} https://x/a /a",
            "0".repeat(64)
        ))
        .is_empty());
        assert_eq!(
            body("ADD https://github.com/o/r.git#main /src")[0].0,
            "remote-add"
        );
        assert!(body(&format!(
            "ADD https://github.com/o/r.git#{} /src",
            "a".repeat(40)
        ))
        .is_empty());
        assert!(body("ADD app.tar.gz /").is_empty());
        assert_eq!(body("ADD . /app")[0].0, "add-instead-of-copy");
        assert_eq!(
            body("ARG JAR_FILE\nADD ${JAR_FILE} app.jar")[0].0,
            "add-instead-of-copy"
        );
        assert_eq!(
            body("ARG APP\nADD target/${APP}.jar /opt/app/")[0].0,
            "add-instead-of-copy"
        );
        assert_eq!(
            body("ARG SCRIPT\nADD $SCRIPT /usr/local/bin/entrypoint.sh")[0].0,
            "add-instead-of-copy"
        );
        assert!(body("ARG SRC\nADD $SRC /app").is_empty());
        assert!(body("ARG TAR\nADD $TAR /opt/app/").is_empty());
        assert!(body("ARG TAR\nADD $TAR /opt/app.tar.gz").is_empty());
        assert!(body("ARG URL\nADD --checksum=sha256:abc $URL app.jar").is_empty());
        assert!(
            body("ARG VER\nADD --checksum=sha256:abc https://example.com/${VER}.jar /app/")
                .is_empty()
        );
        assert!(body("ARG DIR\nADD $DIR /opt/app.jar/").is_empty());
        assert!(body("ARG A B\nADD $A $B app.jar").is_empty());
        assert!(body("ARG A B\nADD target/${A}.jar ${B}.tar.gz /dest/").is_empty());
        // Remote and variable-prefixed unexpanded ADD sources must stay unchecked, never "use COPY".
        assert!(body(
            "ARG TARGETARCH\nADD https://github.com/x/y/releases/download/v1.2.3/tool_${TARGETARCH}.deb /tmp/"
        )
        .is_empty());
        assert!(body(
            "ARG VERSION\nADD https://dl.k8s.io/release/${VERSION}/bin/linux/amd64/kubectl /usr/local/bin/kubectl.sh"
        )
        .is_empty());
        assert!(body("ARG HOST\nADD http://${HOST}/pkg.rpm /tmp/pkg.rpm").is_empty());
        assert!(body(
            "ARG VER\nADD --chmod=755 \"https://example.com/${VER}/install.sh\" /usr/local/bin/install.sh"
        )
        .is_empty());
        assert!(
            body("ARG REF\nADD git@git.example:org/repo.git#${REF}:scripts/run.sh /x/").is_empty()
        );
        assert!(body("ARG SCHEME\nADD ${SCHEME}://example.com/a.json /etc/a.json").is_empty());
        assert!(body("ARG BASE_URL\nADD ${BASE_URL}/app.jar /app/").is_empty());
        assert!(body("ARG BASE_URL\nADD ${BASE_URL}/x.jar /tmp/x.jar").is_empty());
        assert!(body("ARG BASE_URL\nADD $BASE_URL/x.jar /app/").is_empty());
        assert!(body("ARG NAME\nADD ${NAME}.jar /app/").is_empty());
        assert_eq!(
            body("COPY --from=nginx:1.27 /etc/nginx /n")[0],
            ("unpinned-image".into(), "low".into(), 3)
        );
        assert_eq!(body("COPY --from=host:5000/img /a /b")[0].1, "medium");
        assert!(body(&format!(
            "COPY --from=img:latest@sha256:{} /a /b\nCOPY --from=0 /a /b",
            "0".repeat(64)
        ))
        .is_empty());
        assert_eq!(body("EXPOSE 8000-8100 20-30/udp")[0].0, "ssh-port");
        assert!(body("EXPOSE 1-4000000000").len() == 1);
        let budget = Budget::new(1 << 20);
        let file = parse(
            &pinned("USER app\nADD https://u:secretpass@x/a?token=abc /a\n"), // trufflehog:ignore (fake test URL)
            &budget,
        )
        .unwrap();
        assert_eq!(check(&file, &budget).found[0].value, "https://x/a");
    }

    #[test]
    fn unpinned_installs_reach_the_results_with_severity_message_and_unchecked_rows() {
        let digest = "0".repeat(64);
        let text = format!(
            "# escape=`\nFROM alpine@sha256:{digest}\nUSER app\n\
             RUN [\"apk\", \"add\", \"curl\"]\n\
             RUN <<EOF\nset -e\napt-get install -y git\nEOF\n\
             RUN pip install `\n    flask\n\
             RUN apt-get install -y $PACKAGES\n\
             RUN xargs -a /tmp/packages apt-get install -y\n\
             ENV PIP_CONSTRAINT=/c.txt\n\
             RUN pip install gunicorn\n\
             SHELL [\"pwsh\", \"-Command\"]\n\
             RUN apt-get install -y vim\n"
        );
        let budget = Budget::new(1 << 24);
        let file = parse(&text, &budget).unwrap();
        let results = check(&file, &budget);
        let line = |at: usize| file.instructions[at].line;
        let found: Vec<_> = results
            .found
            .iter()
            .map(|f| (f.rule, f.severity, f.key, f.value.as_str(), line(f.at)))
            .collect();
        assert_eq!(
            found,
            [
                ("unpinned-package", "low", "command", "apk curl", 4),
                ("unpinned-package", "low", "command", "apt-get git", 5),
                ("unpinned-package", "low", "command", "pip flask", 9),
            ]
        );
        assert!(results
            .found
            .iter()
            .all(|f| f.message == messages::UNPINNED_PACKAGE));
        let unchecked: Vec<_> = results
            .unchecked
            .iter()
            .map(|u| (u.value.as_str(), u.reason, line(u.at)))
            .collect();
        assert_eq!(
            unchecked,
            [
                (
                    "apt-get $PACKAGES",
                    "package list is not known when the file is read",
                    11
                ),
                (
                    "xargs apt-get",
                    "package list is read by xargs from input the scan does not read",
                    12
                ),
                (
                    "pip gunicorn",
                    "versions may be pinned by a constraints file the scan does not read",
                    14
                ),
            ]
        );
        // An export earlier in the same `RUN` names a constraints file too.
        let file = parse(
            &pinned("USER app\nRUN export PIP_CONSTRAINT=/c.txt && pip install flask\n"),
            &budget,
        )
        .unwrap();
        let results = check(&file, &budget);
        assert!(results.found.is_empty());
        assert_eq!(results.unchecked[0].value, "pip flask");
    }
}
