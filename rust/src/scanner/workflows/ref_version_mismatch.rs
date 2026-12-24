//! `ref-version-mismatch` for `vorda workflows`: checks commit-SHA `uses:` pins that carry a
//! `# vX.Y.Z` (or `# vX.Y` / `# vX`) version comment against an offline snapshot of exact SemVer
//! release tags for widely used public GitHub Actions repositories.
//!
//! Only mismatches that are factually provable offline are reported:
//! 1. The pinned commit SHA is a known release of that repository whose tag(s) contradict the
//!    comment (for example, the commit is `v3.8.2` while the comment claims `# v3.8.1` or
//!    `# v300000.8.1`).
//! 2. The comment names an exact `vX.Y.Z` release in the snapshot whose real commit SHA differs
//!    from the pinned SHA (catching spoofed or stale SHAs claiming a known release tag).
//!
//! Unlisted repositories, future releases not in the snapshot, floating non-SemVer comments, and
//! commits without a version comment are never reported.

use super::ref_version_mismatch_tags::REPOS;
use super::{cut, is_full_sha, Mark, Place, Report, Tree};
use serde_json::json;

const RULE: &str = "ref-version-mismatch";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CommentVersion {
    Exact(u64, u64, u64),
    Minor(u64, u64),
    Major(u64),
}

impl CommentVersion {
    fn matches(self, (major, minor, patch): (u64, u64, u64)) -> bool {
        match self {
            Self::Exact(a, b, c) => (major, minor, patch) == (a, b, c),
            Self::Minor(a, b) => (major, minor) == (a, b),
            Self::Major(a) => major == a,
        }
    }
}

/// First whitespace-delimited token after a YAML comment `#` (preceded by whitespace) on `mark`'s line.
fn comment_token(tree: &Tree, mark: Mark) -> Option<&str> {
    let rest = tree.line_from(mark);
    let hash = rest
        .as_bytes()
        .windows(2)
        .position(|w| w[0].is_ascii_whitespace() && w[1] == b'#')
        .map(|i| i + 1)?;
    rest[hash + 1..].split_whitespace().next()
}

/// Parses a plain numeric version token (`v3.8.2`, `3.8.2`, `tag=v3.8.2`, `v3.8`, `v3`).
/// A bare single integer without a leading `v` (such as `# 1234`) is ignored so issue or year
/// numbers in comments are never misread as version tags.
fn parse_comment_version(token: &str) -> Option<CommentVersion> {
    let raw = token.strip_prefix("tag=").unwrap_or(token);
    let (has_v, body) = match raw.strip_prefix(['v', 'V']) {
        Some(rest) => (true, rest),
        None => (false, raw),
    };
    let mut parts = body.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let Some(minor_str) = parts.next() else {
        return has_v.then_some(CommentVersion::Major(major));
    };
    let minor = minor_str.parse::<u64>().ok()?;
    let Some(patch_str) = parts.next() else {
        return Some(CommentVersion::Minor(major, minor));
    };
    if parts.next().is_some() {
        return None;
    }
    let patch = patch_str.parse::<u64>().ok()?;
    Some(CommentVersion::Exact(major, minor, patch))
}

/// The `owner/repo` slug in lowercase for a remote action or reusable workflow target.
fn repo_slug(target: &str) -> Option<String> {
    let mut parts = target.split('/');
    let owner = parts.next()?;
    let repo = parts.next()?;
    if owner.is_empty() || repo.is_empty() {
        return None;
    }
    Some(format!(
        "{}/{}",
        owner.to_ascii_lowercase(),
        repo.to_ascii_lowercase()
    ))
}

impl Report {
    /// Checks a commit-pinned remote `uses:` value (`target@reference`) for a mismatched inline
    /// version comment. `uses_key` is the mapping key node for `uses:`, checked as a fallback when
    /// a block scalar (`uses: |- # v1.2.3`) puts the comment on the header line.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn ref_version_mismatch(
        &mut self,
        tree: &Tree,
        place: &Place,
        uses_key: Option<usize>,
        node: usize,
        mark: Mark,
        uses: &str,
        target: &str,
        reference: &str,
    ) {
        if !is_full_sha(reference) {
            return;
        }
        let Some(slug) = repo_slug(target) else {
            return;
        };
        let Ok(idx) = REPOS.binary_search_by_key(&slug.as_str(), |r| r.repo) else {
            return;
        };
        let (resolved, alias) = tree.resolve(node);
        let value_mark = tree.mark(resolved);
        let (raw_comment, finding_mark, end_line) =
            if let Some(token) = comment_token(tree, value_mark) {
                (token, mark, None)
            } else if alias.is_none() {
                let Some(key_mark) = uses_key.map(|k| tree.mark(k)) else {
                    return;
                };
                if key_mark.0 >= value_mark.0 {
                    return;
                }
                let Some(token) = comment_token(tree, key_mark) else {
                    return;
                };
                if place.alias.is_none() {
                    (token, key_mark, Some(value_mark.0))
                } else {
                    (token, mark, None)
                }
            } else {
                return;
            };
        let Some(claimed) = parse_comment_version(raw_comment) else {
            return;
        };

        let sha = reference.to_ascii_lowercase();
        let tags = REPOS[idx].tags;
        let commit_tags: Vec<_> = tags
            .iter()
            .filter(|&&(_, _, commit_sha, tag_sha)| {
                commit_sha == sha || (!tag_sha.is_empty() && tag_sha == sha)
            })
            .collect();

        let message = if !commit_tags.is_empty() {
            if commit_tags
                .iter()
                .any(|&&(ver, _, _, _)| claimed.matches(ver))
            {
                return;
            }
            let actual = commit_tags.last().unwrap().1;
            let wanted = match claimed {
                CommentVersion::Exact(a, b, c) => tags
                    .iter()
                    .find(|&&(ver, _, _, _)| ver == (a, b, c))
                    .map(|&(_, tag_name, commit_sha, _)| (tag_name, commit_sha)),
                _ => None,
            };
            match wanted {
                Some((wanted_tag, wanted_sha)) => format!(
                    "{} is commented {}, but the pinned commit is release {}. Reviewers and update tools trust the comment, so they will check and patch the wrong version. Change the comment to {}, or pin {} if you meant {}.",
                    cut(uses),
                    cut(raw_comment),
                    actual,
                    actual,
                    wanted_sha,
                    wanted_tag,
                ),
                None => format!(
                    "{} is commented {}, but the pinned commit is release {}. Reviewers and update tools trust the comment, so they will check and patch the wrong version. Change the comment to {}.",
                    cut(uses),
                    cut(raw_comment),
                    actual,
                    actual,
                ),
            }
        } else if let CommentVersion::Exact(a, b, c) = claimed {
            let Some(&(_, tag_name, expected_sha, _)) =
                tags.iter().find(|&&(ver, _, _, _)| ver == (a, b, c))
            else {
                return;
            };
            format!(
                "{} is commented {}, but {} is commit {} and the pinned commit is not a release Vorda knows. The job may run code that nobody reviewed as {}. Pin {}, or update the comment once you know where the pinned commit comes from.",
                cut(uses),
                cut(raw_comment),
                tag_name,
                expected_sha,
                tag_name,
                expected_sha,
            )
        } else {
            return;
        };

        let mut finding = json!({
            "rule": RULE,
            "severity": "medium",
            "uses": cut(uses),
            "comment": cut(raw_comment),
            "message": message,
        });
        if let Some(end) = end_line {
            finding["end_line"] = json!(end);
        }
        self.finding(place, finding_mark, finding);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_table_is_sorted_and_unique() {
        for pair in REPOS.windows(2) {
            assert!(
                pair[0].repo < pair[1].repo,
                "REPOS not sorted: {} vs {}",
                pair[0].repo,
                pair[1].repo
            );
        }
    }

    #[test]
    fn comment_version_parser_handles_semver_and_rejects_prose_or_issue_numbers() {
        assert_eq!(
            parse_comment_version("v3.8.2"),
            Some(CommentVersion::Exact(3, 8, 2))
        );
        assert_eq!(
            parse_comment_version("3.8.2"),
            Some(CommentVersion::Exact(3, 8, 2))
        );
        assert_eq!(
            parse_comment_version("tag=v3.8.2"),
            Some(CommentVersion::Exact(3, 8, 2))
        );
        assert_eq!(
            parse_comment_version("v3.8"),
            Some(CommentVersion::Minor(3, 8))
        );
        assert_eq!(parse_comment_version("v3"), Some(CommentVersion::Major(3)));
        assert_eq!(parse_comment_version("V4"), Some(CommentVersion::Major(4)));
        assert_eq!(parse_comment_version("3"), None);
        assert_eq!(parse_comment_version("2026"), None);
        assert_eq!(parse_comment_version("v3.x"), None);
        assert_eq!(parse_comment_version("v3.8.2-beta.1"), None);
        assert_eq!(parse_comment_version("zizmor:"), None);
        assert_eq!(parse_comment_version("some"), None);
    }
}
