//! `archived-uses` for `vorda workflows`: a remote action or reusable workflow from a repository
//! its owner has archived, so it gets no more fixes, security fixes included.
//!
//! Offline, the archived repositories are a pinned list: zizmor 1.33.1's
//! `data/archived-repos.txt` (MIT licensed; see `THIRD_PARTY_NOTICES.md`), as of zizmor commit
//! `7f94ecb` (2026-11-23). A repository archived after that is not known, and one unarchived
//! since is still listed.

use super::{cut, Mark, Place, Report};
use serde_json::json;
use std::collections::HashSet;
use std::sync::LazyLock;

/// The archived repositories, as lower-case `owner/repo`.
static ARCHIVED: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    include_str!("archived/archived-repos.txt")
        .lines()
        .map(str::trim)
        .filter(|slug| !slug.is_empty())
        .collect()
});

impl Report {
    /// `archived-uses` for a remote `uses:` value (`target` is the part before any `@`), or a
    /// pre-commit hook repository; `kind` names what to replace it with.
    pub(super) fn archived(
        &mut self,
        place: &Place,
        mark: Mark,
        uses: &str,
        target: &str,
        kind: &str,
    ) {
        let mut parts = target.split('/');
        let (Some(owner), Some(repo)) = (parts.next(), parts.next()) else {
            return;
        };
        let name = format!("{owner}/{repo}").to_ascii_lowercase();
        if !ARCHIVED.contains(name.as_str()) {
            return;
        }
        let shown = cut(&format!("{owner}/{repo}"));
        self.finding(
            place,
            mark,
            json!({
                "rule": "archived-uses",
                "severity": "medium",
                "uses": cut(uses),
                "message": format!("{shown} is an archived repository, so it gets no more fixes, security fixes included; replace it with a maintained {kind}"),
            }),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pinned_list_is_lower_case_owner_and_repo() {
        assert_eq!(ARCHIVED.len(), 153);
        assert!(ARCHIVED.contains("actions/setup-ruby"));
        assert!(ARCHIVED.contains("pre-commit/mirrors-prettier"));
        assert!(!ARCHIVED.contains("actions/checkout"));
        for slug in ARCHIVED.iter() {
            assert_eq!(*slug, slug.to_ascii_lowercase());
            assert_eq!(slug.split('/').count(), 2, "{slug}");
        }
    }
}
