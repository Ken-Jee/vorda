//! `artipacked` for `vorda workflows`: an `actions/checkout` that leaves the job's token in the
//! checked-out repository's `.git/config` (no `persist-credentials: false`, a checkout before v6),
//! followed in the same job or composite action by an `actions/upload-artifact` whose `path:`
//! holds that `.git` folder, in a version that uploads hidden files. Anyone who can download the
//! artifact (on a public repository, anyone) gets the token.

use super::triggers::LINE_WORK;
use super::{cut, is_full_sha, Mark, Place, Report, Tree};
use serde_json::json;

/// A version `major.minor.patch`; a part left out of a tag (`v4`) is the newest of that line.
type Version = (u64, u64, u64);

const MESSAGE: &str = "this checkout leaves the job's token in {folder}.git/config, and actions/upload-artifact in step {step} uploads that .git folder, so anyone who can download the artifact gets the token; set persist-credentials: false on the checkout, or upload only the files you need";
const UNKNOWN_MESSAGE: &str = "this checkout leaves the job's token in {folder}.git/config, and actions/upload-artifact in step {step} uploads that folder; its version is unknown (a branch or a SHA with no full # vX.Y.Z comment), so it may include hidden files such as .git; set persist-credentials: false on the checkout, or upload only the files you need";

/// A version from a tag such as `v4.2` or `4` (missing parts are the newest).
fn version(tag: &str) -> Option<Version> {
    let mut parts = tag
        .trim()
        .strip_prefix('v')
        .unwrap_or(tag.trim())
        .split('.');
    let mut part = |must: bool| -> Option<u64> {
        match parts.next() {
            Some(p) => p.parse().ok(),
            None if !must => Some(u64::MAX),
            None => None,
        }
    };
    let major = part(true)?;
    Some((major, part(false)?, part(false)?))
}

/// The first word of the comment after a `uses:` value (`v4.2.1` in `@SHA # v4.2.1`).
pub(super) fn comment(tree: &Tree, node: usize) -> Option<&str> {
    let (target, _) = tree.resolve(node);
    let rest = tree.line_from(tree.mark(target));
    rest.split_once(" #")?.1.split_whitespace().next()
}

/// The version a `uses:` value names: its tag, or for a full SHA the `# vX.Y.Z` comment after it.
fn uses_version(tree: &Tree, node: usize, reference: &str) -> Option<Version> {
    if !is_full_sha(reference) {
        return version(reference);
    }
    let comment = comment(tree, node)?;
    // `# v4` may sit on any v4 commit, so only a full `vX.Y.Z` says which one.
    (comment.split('.').count() == 3)
        .then(|| version(comment))
        .flatten()
}

/// The major version a `uses:` value names: its tag, or for a full SHA the comment after it,
/// where `# v6` is enough (every v6 commit keeps the token out of `.git/config`).
pub(super) fn uses_major(tree: &Tree, node: usize, reference: &str) -> Option<u64> {
    if !is_full_sha(reference) {
        return version(reference).map(|v| v.0);
    }
    let label = comment(tree, node)?;
    version(label.strip_prefix("tag=").unwrap_or(label)).map(|v| v.0)
}

/// Whether `persist-credentials` keeps the token (`None` for a `${{ }}` value). Checkout keeps
/// it when the input is left out or is `true` in any case; any other text turns it off.
fn persists(value: Option<&str>) -> Option<bool> {
    match value.map(str::trim) {
        None => Some(true),
        Some(v) if v.contains("${{") => None,
        Some(v) => Some(v.eq_ignore_ascii_case("true")),
    }
}

/// Whether glob segment `pattern` (`*` and `?` wildcards) matches the name `name`.
fn segment_matches(pattern: &str, name: &str) -> bool {
    let (p, n): (Vec<char>, Vec<char>) = (pattern.chars().collect(), name.chars().collect());
    let (mut i, mut j, mut star, mut mark) = (0, 0, None, 0);
    while j < n.len() {
        if i < p.len() && (p[i] == '?' || p[i] == n[j]) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == '*' {
            star = Some(i);
            mark = j;
            i += 1;
        } else if let Some(s) = star {
            i = s + 1;
            mark += 1;
            j = mark;
        } else {
            return false;
        }
    }
    p[i..].iter().all(|&c| c == '*')
}

/// Whether one `upload-artifact` path line selects `folder/.git/config` or a folder above it
/// (`folder` relative to the workspace, empty for the workspace itself). Paths are relative to
/// the workspace; `${{ github.workspace }}` is the workspace; other expressions are not followed.
/// A line that selects a folder takes everything below it, as `actions/glob` does.
fn holds_git(pattern: &str, folder: &str) -> bool {
    let mut pattern = pattern.trim();
    if let Some(rest) = pattern.strip_prefix("${{") {
        let Some((inner, after)) = rest.split_once("}}") else {
            return false;
        };
        if !inner.trim().eq_ignore_ascii_case("github.workspace") {
            return false;
        }
        pattern = after;
    }
    if pattern.starts_with("..") {
        return true;
    }
    let target: Vec<&str> = folder
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .chain([".git", "config"])
        .collect();
    let given: Vec<&str> = pattern
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    // ends[j]: the pattern so far matches the first j parts of `target` exactly. A `**` part
    // matches any number of parts; the line holds the token once all of it matches a leading
    // part of `target` (that folder, with `.git/config` below it, or the file itself).
    let mut ends = vec![false; target.len() + 1];
    ends[0] = true;
    for segment in &given {
        let mut next = vec![false; target.len() + 1];
        for j in 0..=target.len() {
            if !ends[j] {
                continue;
            }
            if *segment == "**" {
                next[j..].iter_mut().for_each(|e| *e = true);
                break;
            }
            if j < target.len() && segment_matches(segment, target[j]) {
                next[j + 1] = true;
            }
        }
        ends = next;
    }
    ends.iter().any(|&e| e)
}

/// Whether the `upload-artifact` `path:` lines, read in order, end with the token included: a
/// line holding it adds it, and a later `!` line holding it takes it out again.
fn uploads_git(paths: &str, folder: &str) -> bool {
    paths
        .lines()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .fold(false, |held, p| match p.strip_prefix('!') {
            Some(exclude) => held && !holds_git(exclude, folder),
            None => held || holds_git(p, folder),
        })
}

/// A checkout in the steps so far whose token is still in its `.git/config`.
struct Held<'a> {
    place: Place<'a>,
    mark: Mark,
    uses: &'a str,
    folder: String,
}

impl Report {
    /// The `artipacked` check of each job's steps, or of a composite action's steps.
    pub(super) fn artifacts(&mut self, tree: &Tree, path: &str, root: usize, action: bool) {
        let top = Place {
            path,
            tree,
            job: None,
            step: None,
            step_id: None,
            alias: None,
        };
        if action {
            if let Some(steps) = tree.get(root, "runs").and_then(|r| tree.get(r, "steps")) {
                self.artifact_steps(tree, top, steps);
            }
            return;
        }
        let jobs = tree.get(root, "jobs").and_then(|j| tree.map(j));
        for &(id, job) in jobs.unwrap_or_default() {
            if tree.spent() {
                return;
            }
            let (job, alias) = tree.resolve(job);
            if let (Some(name), Some(steps)) = (tree.str(id), tree.get(job, "steps")) {
                let place = Place {
                    job: Some(name),
                    alias,
                    ..top
                };
                self.artifact_steps(tree, place, steps);
            }
        }
    }

    fn artifact_steps<'a>(&mut self, tree: &'a Tree, place: Place<'a>, steps: usize) {
        let (steps, alias) = tree.resolve(steps);
        let place = place.through(alias);
        let mut held: Vec<Held> = Vec::new();
        let steps = tree.seq(steps);
        for (i, &step) in steps.iter().enumerate() {
            if tree.spent() {
                return;
            }
            let (step, inner) = tree.resolve(step);
            let place = Place {
                step: Some(i + 1),
                step_id: tree.get(step, "id").and_then(|id| tree.str(id)),
                ..place.through(inner)
            };
            let Some(node) = tree.get(step, "uses") else {
                continue;
            };
            let Some(uses) = super::uses_str(tree, node) else {
                continue;
            };
            let Some((action, reference)) = uses.split_once('@') else {
                continue;
            };
            let input = |key: &str| {
                let with = tree.get(step, "with")?;
                tree.str(tree.get(with, key)?)
            };
            let action = action.to_ascii_lowercase();
            if action == "actions/checkout" {
                let major = uses_major(tree, node, reference);
                let persist = input("persist-credentials");
                if steps.len() == 1
                    && place.job.is_some()
                    && tree.get(step, "with").is_none()
                    && major.is_some_and(|v| v < 6)
                {
                    self.finding(&place, tree.mark(node), json!({
                        "rule": "artipacked",
                        "severity": "low",
                        "message": "this checkout persists credentials in .git/config by default and is the job's only step; set persist-credentials: false to avoid saving an unused credential",
                        "uses": cut(uses),
                    }));
                }
                if persists(persist) == Some(true) && !major.is_some_and(|v| v >= 6) {
                    let folder = input("path").unwrap_or("").trim().trim_matches('/');
                    held.push(Held {
                        place,
                        mark: tree.mark(node),
                        uses,
                        folder: folder.trim_start_matches("./").to_string(),
                    });
                }
            } else if action == "actions/upload-artifact" && !held.is_empty() {
                let known = uses_version(tree, node, reference);
                // v4.4.0 (2024-08-30) and v3.2.0 skip hidden files unless asked to keep them.
                let skips = |v: Version| v >= (4, 4, 0) || (v.0 == 3 && v >= (3, 2, 0));
                let hidden = input("include-hidden-files")
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("true") || v.contains("${{"));
                if !hidden && known.is_some_and(skips) {
                    continue;
                }
                let paths = input("path").unwrap_or("");
                tree.spend(paths.len() as u64);
                for checkout in &held {
                    // Each pair is checked once; many checkouts and uploads must not be free.
                    tree.spend(LINE_WORK + paths.len() as u64 * (checkout.folder.len() as u64 + 3));
                    if tree.spent() {
                        return;
                    }
                    if !uploads_git(paths, &checkout.folder) {
                        continue;
                    }
                    let folder = match checkout.folder.as_str() {
                        "" => String::new(),
                        f => format!("{}/", cut(f)),
                    };
                    let message = if known.is_some() || hidden {
                        MESSAGE
                    } else {
                        UNKNOWN_MESSAGE
                    };
                    self.finding(
                        &checkout.place,
                        checkout.mark,
                        json!({
                            "rule": "artipacked",
                            "severity": if known.is_some() || hidden { "high" } else { "medium" },
                            "message": message
                                .replace("{folder}", &folder)
                                .replace("{step}", &(i + 1).to_string()),
                            "uses": cut(checkout.uses),
                            "upload": cut(tree.str(node).unwrap_or("")),
                            "upload_step": i + 1,
                        }),
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_and_persist_values_are_read() {
        assert_eq!(version("v4"), Some((4, u64::MAX, u64::MAX)));
        assert_eq!(version("v4.3.6"), Some((4, 3, 6)));
        assert_eq!(version("4.4"), Some((4, 4, u64::MAX)));
        assert_eq!(version("main"), None);
        assert_eq!(persists(None), Some(true));
        assert_eq!(persists(Some("False")), Some(false));
        assert_eq!(persists(Some("true")), Some(true));
        assert_eq!(persists(Some("${{ inputs.keep }}")), None);
        assert_eq!(persists(Some("no")), Some(false));
        assert_eq!(persists(Some("TRUE")), Some(true));
    }

    #[test]
    fn upload_paths_that_hold_the_git_folder() {
        for (pattern, folder) in [
            (".", ""),
            ("./", ""),
            ("${{ github.workspace }}", ""),
            ("${{github.workspace}}/", ""),
            ("**", ""),
            ("*", ""),
            ("**/*", "src"),
            (".git", ""),
            ("src", "src"),
            ("src/", "src"),
            ("./src/*", "src"),
            ("..", "src"),
            ("", "src"),
            ("**/.git", ""),
            (".git/config", ""),
            ("**/config", "src"),
        ] {
            assert!(holds_git(pattern, folder), "{pattern} {folder}");
        }
        for (pattern, folder) in [
            ("dist/", ""),
            ("${{ github.workspace }}/reports", ""),
            ("${{ runner.temp }}", ""),
            ("*.zip", ""),
            ("tools/", "src"),
            ("src/out", "src"),
            ("**/target/surefire-reports/*.xml", ""),
            ("**/*.xml", ""),
            (".git/objects", ""),
        ] {
            assert!(!holds_git(pattern, folder), "{pattern} {folder}");
        }
        assert!(!uploads_git(".\n!.git", ""));
        assert!(!uploads_git("**\n!**/.git/config", ""));
        assert!(uploads_git("!.git\n.", ""));
        assert!(uploads_git(".\n!dist", ""));
    }
}
