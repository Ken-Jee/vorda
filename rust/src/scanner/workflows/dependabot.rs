//! `.github/dependabot.yml` (and `.yaml`) for `vorda workflows`: checks each `updates:` entry for
//! `dependabot-cooldown`, requiring at least 7 days before Dependabot opens version-update pull
//! requests for newly published releases.
//!
//! Follows GitHub's Dependabot v2 options reference and zizmor 1.33.1's `dependabot-cooldown`
//! audit:
//! - Entries with `open-pull-requests-limit: 0` have version updates disabled (cooldown applies
//!   only to version updates, not security updates) and are skipped.
//! - Ecosystems that support semver cooldowns (`semver-major-days`, `semver-minor-days`,
//!   `semver-patch-days`) are checked against those fields when set; when all three are present,
//!   Dependabot does not fall back to `default-days`.
//! - Non-semver ecosystems always use `default-days`; unknown ecosystems with all three semver
//!   fields set and no qualifying `default-days` are reported as `unchecked` rather than clean.
//! - `cooldown.exclude` containing `*` disables the cooldown for every package and is reported.
//! - Invalid or repeated-key configurations fail closed with an error, never clean.

use super::pre_commit::repeated_key;
use super::{cut, Mark, Place, Report, Tree, FINDING_WORK};
use serde_json::json;

/// Minimum wait in days before opening version-update PRs for new releases (zizmor default).
const MIN_DAYS: u64 = 7;

/// Ecosystems where GitHub Dependabot supports `semver-major-days`, `semver-minor-days` and
/// `semver-patch-days`, from GitHub's Dependabot options reference.
const SEMVER_ECOSYSTEMS: [&str; 22] = [
    "apm",
    "bun",
    "bundler",
    "cargo",
    "composer",
    "conda",
    "deno",
    "dotnet-sdk",
    "elm",
    "gomod",
    "gradle",
    "julia",
    "maven",
    "mix",
    "npm",
    "nuget",
    "pip",
    "pub",
    "rust-toolchain",
    "sbt",
    "swift",
    "uv",
];

/// Ecosystems where GitHub Dependabot does not support semver-specific cooldown fields.
const NON_SEMVER_ECOSYSTEMS: [&str; 12] = [
    "bazel",
    "devcontainers",
    "docker",
    "docker-compose",
    "gitsubmodule",
    "github-actions",
    "helm",
    "nix",
    "opentofu",
    "pre-commit",
    "terraform",
    "vcpkg",
];

const SEMVER_FIELDS: [&str; 3] = [
    "semver-major-days",
    "semver-minor-days",
    "semver-patch-days",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Days {
    Missing,
    Value(u64),
    Invalid,
}

fn find_key(tree: &Tree, entries: &[(usize, usize)], name: &str) -> Option<(usize, usize)> {
    entries
        .iter()
        .copied()
        .find(|&(key, _)| tree.str(key) == Some(name))
}

fn parse_days(tree: &Tree, node: usize) -> (Days, Option<Mark>) {
    let (resolved, alias) = tree.resolve(node);
    if tree.is_null(resolved) {
        return (Days::Missing, alias);
    }
    let Some(text) = tree.str(resolved) else {
        return (Days::Invalid, alias);
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return (Days::Missing, alias);
    }
    match trimmed.parse::<u64>() {
        Ok(days) => (Days::Value(days), alias),
        Err(_) => (Days::Invalid, alias),
    }
}

fn version_updates_disabled(tree: &Tree, fields: &[(usize, usize)]) -> bool {
    let Some((_, val)) = find_key(tree, fields, "open-pull-requests-limit") else {
        return false;
    };
    let (resolved, _) = tree.resolve(val);
    if tree.is_null(resolved) {
        return false;
    }
    tree.str(resolved)
        .and_then(|s| s.trim().parse::<u64>().ok())
        == Some(0)
}

fn excludes_everything(tree: &Tree, node: usize) -> bool {
    let (resolved, _) = tree.resolve(node);
    if let Some(items) = tree.sequence(resolved) {
        return items.iter().any(|&item| {
            let (item, _) = tree.resolve(item);
            !tree.is_null(item) && tree.str(item).is_some_and(|s| s.trim() == "*")
        });
    }
    !tree.is_null(resolved) && tree.str(resolved).is_some_and(|s| s.trim() == "*")
}

fn day_word(days: u64) -> &'static str {
    if days == 1 {
        "day"
    } else {
        "days"
    }
}

impl Report {
    /// Checks a Dependabot config. Returns false when the file has no `updates:` list, which
    /// Dependabot v2 requires.
    pub(super) fn dependabot(&mut self, path: &str, tree: &Tree, root: usize) -> bool {
        if let Some((key, (line, _))) = repeated_key(tree) {
            self.error(
                path,
                &format!(
                    "line {line}: repeats the key {} in one mapping, and YAML parsers keep only one copy; not checked",
                    cut(key)
                ),
            );
            return true;
        }
        let Some(root_map) = tree.map(root) else {
            return false;
        };
        match find_key(tree, root_map, "version") {
            Some((_, ver_node)) => {
                let (ver_node, _) = tree.resolve(ver_node);
                let ok =
                    !tree.is_null(ver_node) && tree.str(ver_node).is_some_and(|s| s.trim() == "2");
                if !ok {
                    let (line, _) = tree.mark(ver_node);
                    self.error(
                        path,
                        &format!(
                            "line {line}: unsupported Dependabot config version (expected version: 2); not checked"
                        ),
                    );
                    return true;
                }
            }
            None => {
                self.error(
                    path,
                    "missing Dependabot config version (expected version: 2); not checked",
                );
                return true;
            }
        }
        let Some((_, updates_node)) = find_key(tree, root_map, "updates") else {
            return false;
        };
        let (updates_node, alias) = tree.resolve(updates_node);
        let Some(entries) = tree.sequence(updates_node) else {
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
            let (entry, entry_alias) = tree.resolve(entry);
            let place = base.through(entry_alias);
            let Some(fields) = tree.map(entry) else {
                self.bad_dependabot_entry(
                    &place,
                    tree.mark(entry),
                    "an updates entry is not a mapping; not a valid Dependabot config entry",
                );
                continue;
            };
            let Some((eco_key, eco_val)) = find_key(tree, fields, "package-ecosystem") else {
                self.bad_dependabot_entry(
                    &place,
                    tree.mark(entry),
                    "an updates entry has no package-ecosystem: text; not a valid Dependabot config entry",
                );
                continue;
            };
            let (eco_val, eco_alias) = tree.resolve(eco_val);
            let Some(ecosystem) = tree
                .str(eco_val)
                .filter(|s| !tree.is_null(eco_val) && !s.trim().is_empty())
                .map(str::trim)
            else {
                self.bad_dependabot_entry(
                    &place.through(eco_alias),
                    tree.mark(eco_key),
                    "an updates entry has no package-ecosystem: text; not a valid Dependabot config entry",
                );
                continue;
            };
            if version_updates_disabled(tree, fields) {
                continue;
            }
            self.check_dependabot_cooldown(tree, place, fields, ecosystem, tree.mark(eco_key));
        }
        true
    }

    fn check_dependabot_cooldown(
        &mut self,
        tree: &Tree,
        place: Place,
        fields: &[(usize, usize)],
        ecosystem: &str,
        eco_mark: Mark,
    ) {
        let eco_shown = cut(ecosystem);
        let Some((cd_key, cd_val)) = find_key(tree, fields, "cooldown") else {
            self.cooldown_finding(
                &place,
                eco_mark,
                &eco_shown,
                "cooldown",
                format!(
                    "Dependabot updates for {eco_shown} do not set a cooldown, so new package releases can open pull requests after only 3 days before a hijacked release is noticed; add a cooldown block with default-days: {MIN_DAYS} or more"
                ),
            );
            return;
        };
        let cd_mark = tree.mark(cd_key);
        let (cd_val, cd_alias) = tree.resolve(cd_val);
        let cd_place = place.through(cd_alias);
        if tree.is_null(cd_val) {
            self.cooldown_finding(
                &cd_place,
                cd_mark,
                &eco_shown,
                "default-days",
                format!(
                    "Dependabot updates for {eco_shown} set a cooldown block without default-days, so updates wait only 3 days and can pull in a newly hijacked release too soon; add default-days: {MIN_DAYS} or more under cooldown"
                ),
            );
            return;
        }
        let Some(cd_fields) = tree.map(cd_val) else {
            self.bad_dependabot_entry(
                &cd_place,
                cd_mark,
                "cooldown is not a mapping; not a valid Dependabot config entry",
            );
            return;
        };
        if let Some((ex_key, ex_val)) = find_key(tree, cd_fields, "exclude") {
            let (_, ex_alias) = tree.resolve(ex_val);
            if excludes_everything(tree, ex_val) {
                self.cooldown_finding(
                    &cd_place.through(ex_alias),
                    tree.mark(ex_key),
                    &eco_shown,
                    "exclude",
                    format!(
                        "Dependabot cooldown for {eco_shown} excludes every package (*), which turns off the cooldown wait and lets newly published or hijacked releases open pull requests right away; remove * from cooldown exclude"
                    ),
                );
            }
        }
        let lower = ecosystem.to_ascii_lowercase();
        let supports_semver = SEMVER_ECOSYSTEMS.contains(&lower.as_str());
        let known_non_semver = NON_SEMVER_ECOSYSTEMS.contains(&lower.as_str());

        let mut semver_present = 0usize;
        let mut semver_all_ok = true;
        for field in SEMVER_FIELDS {
            let Some((k, v)) = find_key(tree, cd_fields, field) else {
                semver_all_ok = false;
                continue;
            };
            let (days, val_alias) = parse_days(tree, v);
            let field_place = cd_place.through(val_alias);
            match days {
                Days::Missing => {
                    semver_all_ok = false;
                }
                Days::Invalid => {
                    semver_all_ok = false;
                    self.bad_dependabot_entry(
                        &field_place,
                        tree.mark(k),
                        &format!("{field} is not a whole number of days; not checked"),
                    );
                }
                Days::Value(n) => {
                    semver_present += 1;
                    if n < MIN_DAYS {
                        semver_all_ok = false;
                        if supports_semver {
                            let unit = day_word(n);
                            self.cooldown_finding(
                                &field_place,
                                tree.mark(k),
                                &eco_shown,
                                field,
                                format!(
                                    "Dependabot updates for {eco_shown} wait only {n} {unit} ({field}), which can pull in a newly published or hijacked release before it is caught; raise {field} to at least {MIN_DAYS}"
                                ),
                            );
                        }
                    }
                }
            }
        }
        if supports_semver && semver_present == SEMVER_FIELDS.len() {
            return;
        }
        let unknown_semver_bypass = !supports_semver
            && !known_non_semver
            && semver_present == SEMVER_FIELDS.len()
            && semver_all_ok;

        match find_key(tree, cd_fields, "default-days") {
            None => {
                if unknown_semver_bypass {
                    self.unchecked_dependabot(
                        &cd_place,
                        cd_mark,
                        &eco_shown,
                        "unknown package ecosystem; cannot tell offline whether semver cooldown settings replace default-days",
                    );
                } else {
                    self.cooldown_finding(
                        &cd_place,
                        cd_mark,
                        &eco_shown,
                        "default-days",
                        format!(
                            "Dependabot updates for {eco_shown} set a cooldown block without default-days, so updates wait only 3 days and can pull in a newly hijacked release too soon; add default-days: {MIN_DAYS} or more under cooldown"
                        ),
                    );
                }
            }
            Some((dd_key, dd_val)) => {
                let (days, dd_alias) = parse_days(tree, dd_val);
                let dd_place = cd_place.through(dd_alias);
                let dd_mark = tree.mark(dd_key);
                match days {
                    Days::Missing => {
                        if unknown_semver_bypass {
                            self.unchecked_dependabot(
                                &dd_place,
                                dd_mark,
                                &eco_shown,
                                "unknown package ecosystem; cannot tell offline whether semver cooldown settings replace default-days",
                            );
                        } else {
                            self.cooldown_finding(
                                &dd_place,
                                cd_mark,
                                &eco_shown,
                                "default-days",
                                format!(
                                    "Dependabot updates for {eco_shown} leave cooldown default-days empty, so updates wait only 3 days and can pull in a newly hijacked release too soon; set default-days: {MIN_DAYS} or more"
                                ),
                            );
                        }
                    }
                    Days::Invalid => {
                        self.bad_dependabot_entry(
                            &dd_place,
                            dd_mark,
                            "default-days is not a whole number of days; not checked",
                        );
                    }
                    Days::Value(n) if n < MIN_DAYS => {
                        if unknown_semver_bypass {
                            self.unchecked_dependabot(
                                &dd_place,
                                dd_mark,
                                &eco_shown,
                                "unknown package ecosystem; cannot tell offline whether semver cooldown settings replace default-days",
                            );
                        } else {
                            let unit = day_word(n);
                            self.cooldown_finding(
                                &dd_place,
                                dd_mark,
                                &eco_shown,
                                "default-days",
                                format!(
                                    "Dependabot updates for {eco_shown} wait only {n} {unit} (default-days), which can pull in a newly published or hijacked release before it is caught; raise default-days to at least {MIN_DAYS}"
                                ),
                            );
                        }
                    }
                    Days::Value(_) => {}
                }
            }
        }
    }

    fn cooldown_finding(
        &mut self,
        place: &Place,
        mark: Mark,
        ecosystem: &str,
        setting: &str,
        message: String,
    ) {
        self.finding(
            place,
            mark,
            json!({
                "rule": "dependabot-cooldown",
                "severity": "medium",
                "ecosystem": ecosystem,
                "setting": setting,
                "message": message,
            }),
        );
    }

    fn bad_dependabot_entry(&mut self, place: &Place, mark: Mark, why: &str) {
        place.tree.spend(FINDING_WORK);
        if place.tree.spent() {
            return;
        }
        let (line, _) = place.alias.unwrap_or(mark);
        self.error(place.path, &format!("line {line}: {why}"));
    }

    fn unchecked_dependabot(&mut self, place: &Place, mark: Mark, ecosystem: &str, why: &str) {
        place.tree.spend(FINDING_WORK);
        if place.tree.spent() {
            return;
        }
        let at = Self::line(place, mark);
        self.unchecked.push(json!({
            "rule": "dependabot-cooldown",
            "path": place.path,
            "line": at["line"],
            "column": at["column"],
            "job": null,
            "step": null,
            "ecosystem": ecosystem,
            "reason": why,
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecosystem_tables_are_disjoint_and_lower_case() {
        for eco in SEMVER_ECOSYSTEMS.iter().chain(NON_SEMVER_ECOSYSTEMS.iter()) {
            assert_eq!(*eco, eco.to_ascii_lowercase());
            assert!(!eco.is_empty());
        }
        for eco in SEMVER_ECOSYSTEMS {
            assert!(!NON_SEMVER_ECOSYSTEMS.contains(&eco), "{eco}");
        }
    }
}
