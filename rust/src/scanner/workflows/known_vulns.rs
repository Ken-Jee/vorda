//! `known-vulnerable-actions` for `vorda workflows`: a `uses:` ref that a GitHub Actions advisory
//! in the offline database covers. Tags are read by the database's own rules, where a moving tag
//! such as `v4` is unknown when its line holds both affected and fixed releases. A commit SHA is
//! affected when an advisory's commit range starts at it or names it last affected. Otherwise the
//! `# vX.Y.Z` comment after it decides, and the result says it rests on that comment alone; a SHA with no comment is
//! listed as unchecked, never as clear.

use super::artipacked::comment;
use super::{cut, is_full_sha, Mark, Place, Report, Tree, FINDING_WORK};
use crate::scanner::osvdb::{root, LocalDb};
use serde_json::{json, Value};
use std::collections::HashMap;

/// At most this many fixed versions are shown per finding.
const MAX_FIXED: usize = 10;

pub(super) struct Advisories {
    db: LocalDb,
    answers: HashMap<String, Value>,
}

impl Advisories {
    /// The offline database's GitHub Actions advisories, or why they cannot be read.
    pub(super) fn open() -> Result<(Self, Value), String> {
        let mut db = LocalDb::new(&root());
        let fetched_at = db.ready("GitHub Actions")?;
        let status = json!({"checked": true, "source": "offline-db", "fetched_at": fetched_at});
        Ok((
            Self {
                db,
                answers: HashMap::new(),
            },
            status,
        ))
    }

    fn lookup(&mut self, uses: &str) -> Value {
        let db = &mut self.db;
        self.answers
            .entry(uses.to_ascii_lowercase())
            .or_insert_with(|| db.action(uses))
            .clone()
    }
}

/// GitHub's advisory severity as a finding's: critical and high are high, as in zizmor.
fn severity(vuln: &Value) -> &'static str {
    match vuln["severity"]
        .as_str()
        .map(str::to_ascii_uppercase)
        .as_deref()
    {
        Some("LOW") => "low",
        Some("MODERATE" | "MEDIUM") => "medium",
        _ => "high",
    }
}

impl Report {
    /// Checks one remote `uses:` value (`target@reference`) against the advisories.
    pub(super) fn known_vulns(
        &mut self,
        tree: &Tree,
        place: &Place,
        node: usize,
        mark: Mark,
        uses: &str,
    ) {
        let Some(advisories) = self.advisories.as_mut() else {
            return;
        };
        let Some((target, reference)) = uses.split_once('@') else {
            return;
        };
        let commit = is_full_sha(reference);
        let mut row = advisories.lookup(uses);
        // The version comment the answer rests on, when the commit alone left it unknown.
        let mut by_pin = None;
        if let Some(pin) = commit.then(|| comment(tree, node)).flatten() {
            if row["unknown"].is_string() {
                // The commit's own advisories stay; the comment's are added and say what they rest on.
                let by_comment = advisories.lookup(&format!("{target}@{pin}"));
                let mut vulns = row["vulns"].as_array().cloned().unwrap_or_default();
                for vuln in by_comment["vulns"].as_array().into_iter().flatten() {
                    if !vulns.iter().any(|v| v["id"] == vuln["id"]) {
                        let mut vuln = vuln.clone();
                        vuln["basis"] = json!("pin-comment");
                        vulns.push(vuln);
                    }
                }
                row = json!({"vulns": vulns, "unknown": by_comment["unknown"]});
                by_pin = Some(cut(pin));
            }
        }
        let at = Self::line(place, mark);
        let vulns = row["vulns"].as_array().cloned().unwrap_or_default();
        for vuln in &vulns {
            if tree.spent() {
                return;
            }
            let id = vuln["id"].as_str().unwrap_or("");
            let by_comment = vuln["basis"] == "pin-comment";
            // Database text, so each finding shows a bounded part of it.
            let fixed: Vec<String> = vuln["fixed"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .take(MAX_FIXED)
                .map(cut)
                .collect();
            let mut message = format!("{} has a known vulnerability, {id}", cut(uses));
            if let Some(summary) = vuln["summary"].as_str() {
                message.push_str(&format!(": {}", cut(summary)));
            }
            if let (true, Some(pin)) = (by_comment, &by_pin) {
                message.push_str(&format!(" (per pin comment {pin}, unverified)"));
            }
            message.push_str(&match fixed.len() {
                0 => "; no fixed version is published, so replace this action".to_string(),
                _ => format!("; update to a fixed version ({})", fixed.join(", ")),
            });
            self.finding(
                place,
                mark,
                json!({
                    "rule": "known-vulnerable-actions",
                    "severity": severity(vuln),
                    "uses": cut(uses),
                    "advisory": id,
                    "basis": match (by_comment, commit) {
                        (true, _) => "pin-comment",
                        (false, true) => "commit",
                        (false, false) => "tag",
                    },
                    "fixed": fixed,
                    "message": message,
                }),
            );
        }
        if let Some(why) = row["unknown"].as_str() {
            tree.spend(FINDING_WORK);
            if tree.spent() {
                return;
            }
            let reason = match &by_pin {
                Some(pin) => format!("per pin comment {pin} (unverified): {why}"),
                None => why.to_owned(),
            };
            self.unchecked.push(json!({
                "path": place.path,
                "line": at["line"],
                "column": at["column"],
                "job": place.job.map(cut),
                "rule": "known-vulnerable-actions",
                "uses": cut(uses),
                "reason": cut(&reason),
            }));
        } else if by_pin.is_some() && vulns.iter().all(|v| v["basis"] != "pin-comment") {
            tree.spend(FINDING_WORK);
            if tree.spent() {
                return;
            }
            // Clear only by the comment, which nothing checks against the commit.
            self.unverified.push(json!({
                "path": place.path,
                "line": at["line"],
                "column": at["column"],
                "job": place.job.map(cut),
                "uses": cut(uses),
                "pin_comment": by_pin,
            }));
        }
    }
}
