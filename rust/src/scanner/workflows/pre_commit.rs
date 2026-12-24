//! `.pre-commit-config.yaml` for `vorda workflows`: each remote hook repository goes through
//! `archived-uses` and `typosquat-uses`, as zizmor 1.33.1 does. pre-commit clones a `repo:` and
//! runs its hooks on every commit, so a look-alike or archived repository there is as risky as
//! one in a workflow's `uses:`.
//!
//! A `repo:` value is read the way git reads a remote: a URL when it has `://`, otherwise an
//! SCP-style `[user@]host:path` when a `:` comes before any `/`, otherwise a local path. Only a
//! GitHub repository (host `github.com`, in any case) can match the lists. `local`, `meta` (and
//! prek's `builtin`) are hooks defined in place, not repositories.

use super::{cut, Mark, Node, Place, Report, Tree};
use serde_json::json;
use std::collections::HashSet;

/// What a `repo:` value names.
#[derive(Debug, PartialEq)]
enum Target<'a> {
    /// A GitHub repository's `owner/repo`.
    GitHub(&'a str),
    /// A host other than GitHub, a local path, or hooks defined in place: nothing to check.
    Elsewhere,
    /// A GitHub value that is not exactly `owner/repo`: not checked, and why.
    Unclear(&'static str),
}

/// A GitHub account or repository name: letters, digits, `-`, `_` and `.`.
fn github_name(part: &str) -> bool {
    !part.is_empty()
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// The `owner/repo` of a GitHub repository path, after one trailing `/` and one `.git`.
fn slug(path: &str) -> Target<'_> {
    let path = path.strip_suffix('/').unwrap_or(path);
    let path = path.strip_suffix(".git").unwrap_or(path);
    let mut parts = path.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(owner), Some(repo), None) if github_name(owner) && github_name(repo) => {
            Target::GitHub(path)
        }
        _ => Target::Unclear("a github.com repo: that is not exactly owner/repo"),
    }
}

fn target(repo: &str) -> Target<'_> {
    // `local`, `meta` and `builtin` have no `://` or `:`, so they fall through to a path.
    if repo.contains("://") {
        let Ok(url) = url::Url::parse(repo) else {
            return Target::Unclear("a repo: URL that cannot be parsed");
        };
        // Hosts match in any case: the URL parser lower-cases them only for web schemes, and
        // keeps `ssh://` and `git://` hosts as written. A trailing dot names the same host.
        let Some(host) = url.host_str() else {
            return Target::Elsewhere;
        };
        let host = host.strip_suffix('.').unwrap_or(host);
        if !host.eq_ignore_ascii_case("github.com") {
            return Target::Elsewhere;
        }
        // The path must end the value as written: a query or fragment after it, or a path the
        // URL parser rewrote (`.` segments, escapes), is not read.
        // `ssh://` and `git://` URLs may have no path at all.
        let path = url.path();
        return match repo.strip_suffix(path).filter(|_| path.starts_with('/')) {
            Some(head) => slug(&repo[head.len() + 1..]),
            None => Target::Unclear("a github.com repo: URL that is not exactly owner/repo"),
        };
    }
    // SCP-style `[user@]host:path`: git reads it so when a `:` comes before any `/`.
    let Some(colon) = repo.find(':').filter(|&c| !repo[..c].contains('/')) else {
        return Target::Elsewhere;
    };
    let host = repo[..colon]
        .rsplit_once('@')
        .map_or(&repo[..colon], |(_, h)| h);
    let host = host.strip_suffix('.').unwrap_or(host);
    if !host.eq_ignore_ascii_case("github.com") {
        return Target::Elsewhere;
    }
    slug(&repo[colon + 1..])
}

/// The first key that a mapping in the file repeats, with the mark of its second copy. Each
/// mapping node is visited once (an alias shares its anchor's node), and the work is charged.
pub(super) fn repeated_key(tree: &Tree) -> Option<(&str, Mark)> {
    let scalar = |i: usize| match &tree.nodes[i].0 {
        Node::Scalar(s) => Some(s.as_str()),
        Node::Alias(t) => match &tree.nodes[*t].0 {
            Node::Scalar(s) => Some(s.as_str()),
            _ => None,
        },
        _ => None,
    };
    for (node, _) in &tree.nodes {
        let Node::Map(entries) = node else { continue };
        if entries.len() < 2 {
            continue;
        }
        let mut seen = HashSet::new();
        for &(key, _) in entries {
            if let Some(name) = scalar(key) {
                // Hashing reads the whole key, and an alias can reuse one long key in many
                // mappings, so each key read is charged by its length.
                tree.spend(name.len() as u64 + 1);
                if tree.spent() {
                    return None;
                }
                if !seen.insert(name) {
                    return Some((name, tree.mark(key)));
                }
            }
        }
    }
    None
}

impl Report {
    /// Checks a pre-commit config. Returns false when the file has no `repos:` list, which
    /// pre-commit requires.
    pub(super) fn pre_commit(&mut self, path: &str, tree: &Tree, root: usize) -> bool {
        // pre-commit (PyYAML) keeps the last copy of a repeated key and every accessor here reads
        // the first, so such a file is refused, as zizmor refuses it.
        if let Some((key, (line, _))) = repeated_key(tree) {
            self.error(
                path,
                &format!("line {line}: repeats the key {} in one mapping, and pre-commit reads only the last copy; not checked", cut(key)),
            );
            return true;
        }
        let Some(repos) = tree.get(root, "repos") else {
            return false;
        };
        let (repos, alias) = tree.resolve(repos);
        let Some(entries) = tree.sequence(repos) else {
            return false;
        };
        let base = Place {
            path,
            tree,
            job: None,
            step: None,
            step_id: None,
            alias,
        };
        for &entry in entries {
            if tree.spent() {
                break;
            }
            let (entry, alias) = tree.resolve(entry);
            let place = base.through(alias);
            let Some(node) = tree.get(entry, "repo") else {
                self.bad_entry(&place, tree.mark(entry));
                continue;
            };
            let (node, alias) = tree.resolve(node);
            let place = place.through(alias);
            let mark = tree.mark(node);
            let repo = tree
                .str(node)
                .filter(|r| !r.is_empty() && !tree.is_null(node));
            let Some(repo) = repo else {
                self.bad_entry(&place, mark);
                continue;
            };
            match target(repo) {
                Target::GitHub(slug) => {
                    self.archived(&place, mark, repo, slug, "hook repository");
                    self.typosquat(&place, mark, repo, slug);
                }
                Target::Elsewhere => {}
                Target::Unclear(reason) => {
                    for rule in ["archived-uses", "typosquat-uses"] {
                        self.unchecked_repo(&place, mark, rule, repo, reason);
                    }
                }
            }
        }
        true
    }

    /// An entry pre-commit refuses. Charged like a finding, so aliases cannot repeat it without
    /// bound.
    fn bad_entry(&mut self, place: &Place, mark: Mark) {
        place.tree.spend(super::FINDING_WORK);
        if place.tree.spent() {
            return;
        }
        let (line, _) = place.alias.unwrap_or(mark);
        self.error(
            place.path,
            &format!(
                "line {line}: a repos entry has no repo: text; not a valid pre-commit config entry"
            ),
        );
    }

    fn unchecked_repo(&mut self, place: &Place, mark: Mark, rule: &str, repo: &str, why: &str) {
        place.tree.spend(super::FINDING_WORK);
        if place.tree.spent() {
            return;
        }
        let at = Self::line(place, mark);
        self.unchecked.push(json!({
            "rule": rule,
            "path": place.path,
            "line": at["line"],
            "column": at["column"],
            "job": null,
            "step": null,
            "uses": cut(repo),
            "reason": format!("{why}; not checked"),
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_values_are_read_as_git_reads_remotes() {
        let gh = Target::GitHub;
        for (repo, want) in [
            (
                "https://github.com/pre-commit/pre-commit-hooks",
                gh("pre-commit/pre-commit-hooks"),
            ),
            (
                "https://github.com/pre-commit/pre-commit-hooks.git",
                gh("pre-commit/pre-commit-hooks"),
            ),
            (
                "https://github.com/pre-commit/pre-commit-hooks/",
                gh("pre-commit/pre-commit-hooks"),
            ),
            ("https://GitHub.COM/PSF/Black", gh("PSF/Black")),
            ("https://github.com:443/psf/black", gh("psf/black")),
            ("https://user@github.com/psf/black", gh("psf/black")),
            ("http://github.com/psf/black", gh("psf/black")),
            ("git://github.com/psf/black", gh("psf/black")),
            ("ssh://git@github.com/PSFF/BLACK.git", gh("PSFF/BLACK")),
            ("ssh://git@github.com:22/psf/black", gh("psf/black")),
            ("ssh://git@GITHUB.COM/psf/black.git", gh("psf/black")),
            ("git://GitHub.COM/psf/black", gh("psf/black")),
            ("ssh://git@GITHUB.COM./psf/black", gh("psf/black")),
            (
                "git@github.com:pre-commit/mirrors-prettier.git",
                gh("pre-commit/mirrors-prettier"),
            ),
            ("git@GITHUB.com:psf/black", gh("psf/black")),
            ("github.com:psf/black", gh("psf/black")),
            ("local", Target::Elsewhere),
            ("meta", Target::Elsewhere),
            ("builtin", Target::Elsewhere),
            (
                "https://gitlab.com/pre-comit/pre-commit-hooks",
                Target::Elsewhere,
            ),
            ("https://www.github.com/psf/black", Target::Elsewhere),
            (
                "https://github.com.evil.example/psf/black",
                Target::Elsewhere,
            ),
            ("git@gitlab.com:psf/black", Target::Elsewhere),
            ("file:///srv/hooks", Target::Elsewhere),
            ("../hooks", Target::Elsewhere),
            ("./a:b", Target::Elsewhere),
            ("./x@github.com:psf/black", Target::Elsewhere),
            ("/srv/hooks", Target::Elsewhere),
        ] {
            assert_eq!(target(repo), want, "{repo}");
        }
        for repo in [
            "https://github.com/psf",
            "https://github.com/psf/black/tree/main",
            "https://github.com/",
            "https://github.com//black",
            "https://github.com/psf/black?x=1",
            "https://github.com/psf/black#main",
            "https://github.com/ps%66/black",
            "https://github.com/psf/bl%61ck",
            "https://github.com/psf/bl ack",
            "git@github.com:psf",
            "git@github.com:/psf/black",
            "git@github.com:psf/black/extra",
            "https://[bad",
            "ssh://git@github.com",
            "git://github.com",
            "git://github.com:22",
            "git://GITHUB.com",
        ] {
            assert!(matches!(target(repo), Target::Unclear(_)), "{repo}");
        }
    }
}
