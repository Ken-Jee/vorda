//! Reviewed baselines for `vorda secrets` and `vorda workflows`: a JSON file listing accepted
//! findings by fingerprint and path, each with a reviewer's reason. Every string read from a
//! baseline file is redacted, so a token pasted into one is never printed or written back.

use super::secrets::{link, open, plain, redact};
use crate::{Error, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
};

/// What a command's baseline is: its schema, the name its errors use ("secrets" in "not a valid
/// secrets baseline") and how the command's status is worked out again once findings are
/// marked accepted.
pub(super) struct Kind {
    pub schema: &'static str,
    pub name: &'static str,
    pub status: fn(&Value) -> &'static str,
}

/// One reviewed baseline entry.
pub(super) struct Entry {
    fingerprint: String,
    path: String,
    rule: String,
    reason: String,
}

impl Entry {
    fn key(&self) -> (String, String) {
        (self.fingerprint.clone(), same_path(&self.path))
    }

    pub(super) fn rule(&self) -> &str {
        &self.rule
    }

    fn reviewed(&self) -> bool {
        !self.reason.trim().is_empty()
    }

    fn to_json(&self) -> Value {
        json!({
            "fingerprint": self.fingerprint,
            "path": self.path,
            "rule": self.rule,
            "reason": self.reason,
        })
    }
}

fn shown(path: &Path) -> String {
    redact(&path.display().to_string())
}

/// A path as baseline entries compare it: made absolute from the current folder, `.` and
/// `folder/..` parts removed, then written relative to the current folder when it is inside it,
/// with `/` between parts. So `a/b`, `./a/b`, `/repo/a/b` and `../repo/a/b` run in `/repo` all
/// match. Links are not resolved; a path that still differs only fails to match, so the finding
/// counts.
fn same_path(path: &str) -> String {
    use std::path::Component;
    let cwd = std::env::current_dir().unwrap_or_default();
    let joined = cwd.join(path);
    let mut parts = Vec::new();
    for part in joined.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => match parts.last() {
                Some(Component::Normal(_)) => {
                    parts.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                _ => parts.push(part),
            },
            _ => parts.push(part),
        }
    }
    let full: PathBuf = parts.iter().collect();
    let path = full.strip_prefix(&cwd).unwrap_or(&full).to_string_lossy();
    if cfg!(windows) {
        path.replace('\\', "/")
    } else {
        path.into_owned()
    }
}

fn finding_key(finding: &Value) -> (String, String) {
    (
        finding["fingerprint"].as_str().unwrap_or("").to_string(),
        same_path(finding["path"].as_str().unwrap_or("")),
    )
}

/// A SARIF fingerprint for a finding at a path, so the same fingerprint in two files is two
/// results, as in a baseline: `sha256:` and 16 hex characters of `tag`, the fingerprint and the
/// compared path.
pub(super) fn place(tag: &str, fingerprint: &str, path: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(tag.as_bytes());
    hash.update(fingerprint.as_bytes());
    hash.update(b"\0");
    hash.update(same_path(path).as_bytes());
    let hex: String = hash.finalize()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// Reads a baseline file before anything is scanned. A missing file is an empty baseline only
/// when it is about to be written.
pub(super) fn load(kind: &Kind, file: &Path, may_be_missing: bool) -> Result<Vec<Entry>> {
    let stop =
        |problem: &str| Error::new(format!("{}: {problem}; nothing was scanned", shown(file)));
    match fs::symlink_metadata(file) {
        Ok(meta) if link(meta.file_type(), file) => return Err(stop("symbolic link")),
        Ok(meta) if !meta.is_file() => return Err(stop("not a regular file")),
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound && may_be_missing => return Ok(Vec::new()),
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(stop("baseline file not found")),
        Err(e) => return Err(stop(&redact(&e.to_string()))),
    }
    let mut bytes = Vec::new();
    open(file)
        .and_then(|mut f| f.read_to_end(&mut bytes))
        .map_err(|e| stop(&redact(&e.to_string())))?;
    let invalid = |why: String| stop(&format!("not a valid {} baseline ({why})", kind.name));
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|e| invalid(redact(&e.to_string())))?;
    if value["schema"] != kind.schema {
        return Err(invalid(format!("schema is not {}", kind.schema)));
    }
    let Some(list) = value["accepted"].as_array() else {
        return Err(invalid("accepted is not a list".to_string()));
    };
    let mut entries = Vec::new();
    for (n, item) in list.iter().enumerate() {
        let text = |key: &str| item[key].as_str().map(redact);
        let wrong = |what: &str| invalid(format!("entry {} has no valid {what}", n + 1));
        let fingerprint = text("fingerprint")
            .filter(|f| {
                f.strip_prefix("sha256:").is_some_and(|hex| {
                    hex.len() == 16 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                })
            })
            .ok_or_else(|| wrong("fingerprint"))?;
        let path = text("path")
            .filter(|p| !p.is_empty())
            .ok_or_else(|| wrong("path"))?;
        let reason = match &item["reason"] {
            Value::Null => String::new(),
            Value::String(reason) => redact(reason),
            _ => return Err(wrong("reason")),
        };
        entries.push(Entry {
            fingerprint,
            path,
            rule: text("rule").unwrap_or_default(),
            reason,
        });
    }
    Ok(entries)
}

/// The baseline to write after a scan: each entry that has a reason or still matches a finding
/// (every entry when `keep_unmatched`, as a staged scan reads only changed files), then a new
/// entry without a reason for each finding no entry covers, sorted by path. Of two entries for
/// the same fingerprint and path, the one with a reason is kept.
pub(super) fn updated(entries: Vec<Entry>, result: &Value, keep_unmatched: bool) -> Vec<Entry> {
    updated_with_aliases(entries, result, keep_unmatched, &HashMap::new())
}

/// Like [`updated`], also treating any legacy fingerprint in `aliases` (`canonical -> legacy`) as
/// covering its renamed finding so existing reviewed entries stay valid without duplicates.
pub(super) fn updated_with_aliases(
    mut entries: Vec<Entry>,
    result: &Value,
    keep_unmatched: bool,
    aliases: &HashMap<String, String>,
) -> Vec<Entry> {
    let findings = result["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|finding| finding["baseline_eligible"].as_bool() != Some(false))
        .collect::<Vec<_>>();
    let mut found = HashSet::new();
    for finding in &findings {
        let key = finding_key(finding);
        if let Some(legacy_fp) = aliases.get(&key.0) {
            found.insert((legacy_fp.clone(), key.1.clone()));
        }
        found.insert(key);
    }
    let mut seen = HashSet::new();
    entries.sort_by_key(|e| !e.reviewed());
    let mut kept: Vec<Entry> = entries
        .into_iter()
        .filter(|e| {
            (keep_unmatched || e.reviewed() || found.contains(&e.key())) && seen.insert(e.key())
        })
        .collect();
    for finding in findings {
        let (fingerprint, path) = finding_key(finding);
        let alias_seen = aliases
            .get(&fingerprint)
            .is_some_and(|legacy_fp| seen.contains(&(legacy_fp.clone(), path.clone())));
        if !alias_seen && seen.insert((fingerprint.clone(), path.clone())) {
            kept.push(Entry {
                fingerprint,
                path,
                rule: finding["rule"].as_str().unwrap_or("").to_string(),
                reason: String::new(),
            });
        }
    }
    sort(&mut kept);
    kept
}

/// Sorts entries by compared path, then fingerprint, as a baseline file lists them.
pub(super) fn sort(entries: &mut [Entry]) {
    entries.sort_by_key(|e| (same_path(&e.path), e.fingerprint.clone()));
}

/// Writes the baseline through a new file in the same folder, renamed over `file`, so a failed
/// write leaves `file` as it was. The only file the scan commands ever write.
pub(super) fn write(kind: &Kind, file: &Path, entries: &[Entry]) -> Result<()> {
    let body = json!({
        "schema": kind.schema,
        "accepted": entries.iter().map(Entry::to_json).collect::<Vec<_>>(),
    });
    let text = format!("{}\n", serde_json::to_string_pretty(&body)?);
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    let temp = file.with_file_name(format!(".{name}.vorda-{}", std::process::id()));
    let written = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .and_then(|mut out| {
            // A rewrite keeps the old file's permissions, set before anything is written.
            match fs::metadata(file) {
                Ok(old) => out.set_permissions(old.permissions())?,
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            out.write_all(text.as_bytes())?;
            out.sync_all()
        })
        .and_then(|()| fs::rename(&temp, file));
    if let Err(error) = written {
        let _ = fs::remove_file(&temp);
        return Err(Error::new(format!(
            "{}: could not write the baseline: {}; no file was changed",
            shown(file),
            redact(&error.to_string())
        )));
    }
    Ok(())
}

/// Marks each finding a reviewed entry accepts, adds the `baseline` summary and sets the status
/// again. `stale` lists entries matching no finding, left out for a staged scan, which reads only
/// changed files.
pub(super) fn apply(kind: &Kind, result: &mut Value, entries: &[Entry], file: &Path, stale: bool) {
    apply_with_aliases(kind, result, entries, file, stale, &HashMap::new());
}

/// Like [`apply`], also matching any legacy fingerprint in `aliases` (`canonical -> legacy`) so
/// reviewed entries from a renamed rule keep suppressing findings and never go stale.
pub(super) fn apply_with_aliases(
    kind: &Kind,
    result: &mut Value,
    entries: &[Entry],
    file: &Path,
    stale: bool,
    aliases: &HashMap<String, String>,
) {
    let mut by_key = HashMap::new();
    // Of two entries for the same fingerprint and path, the one with a reason counts.
    for entry in entries {
        let slot = by_key.entry(entry.key()).or_insert(entry);
        if entry.reviewed() && !slot.reviewed() {
            *slot = entry;
        }
    }
    let mut used = HashSet::new();
    // Entries for findings no baseline can accept: never stale, listed apart as ignored.
    let mut unapprovable = HashMap::new();
    let (mut accepted, mut needs_reason) = (0, 0);
    for finding in result["findings"].as_array_mut().into_iter().flatten() {
        let key = finding_key(finding);
        let alias_key = aliases.get(&key.0).map(|fp| (fp.clone(), key.1.clone()));
        if finding["baseline_eligible"].as_bool() == Some(false) {
            finding["accepted"] = json!(false);
            let rule = finding["rule"].as_str().unwrap_or_default();
            unapprovable.insert(key, rule);
            if let Some(ak) = alias_key {
                unapprovable.insert(ak, rule);
            }
            continue;
        }
        let direct = by_key.get(&key).copied();
        let aliased = alias_key.as_ref().and_then(|ak| by_key.get(ak).copied());
        let (matched_key, entry) = match (direct, aliased) {
            (Some(d), _) if d.reviewed() => (Some(key), Some(d)),
            (_, Some(a)) if a.reviewed() => (alias_key, Some(a)),
            (Some(d), _) => (Some(key), Some(d)),
            (None, Some(a)) => (alias_key, Some(a)),
            (None, None) => (None, None),
        };
        let reviewed = entry.is_some_and(|e| e.reviewed());
        match entry {
            Some(entry) if reviewed => {
                accepted += 1;
                finding["reason"] = json!(entry.reason);
            }
            Some(_) => needs_reason += 1,
            None => {}
        }
        if let Some(mk) = matched_key {
            used.insert(mk);
        }
        finding["accepted"] = json!(reviewed);
    }
    let mut summary = json!({
        "file": shown(file),
        "accepted": accepted,
        "needs_reason": needs_reason,
    });
    let ignored: Vec<_> = entries
        .iter()
        .filter_map(|entry| {
            let rule = unapprovable.get(&entry.key())?;
            let mut ignored = entry.to_json();
            if entry.rule.is_empty() {
                ignored["rule"] = json!(rule);
            }
            Some(ignored)
        })
        .collect();
    if !ignored.is_empty() {
        summary["ignored"] = json!(ignored);
    }
    if stale {
        summary["stale"] = entries
            .iter()
            .filter(|e| !used.contains(&e.key()) && !unapprovable.contains_key(&e.key()))
            .map(Entry::to_json)
            .collect();
    }
    result["baseline"] = summary;
    result["status"] = json!((kind.status)(result));
}

fn unknown_iam_recipient(row: &Value) -> bool {
    matches!(
        row["rule"].as_str(),
        Some(
            "tf-aws-iam-sensitive-read-any-resource"
                | "tf-aws-iam-admin-policy"
                | "tf-aws-iam-full-iam-access"
                | "tf-aws-iam-passrole-any-resource"
        )
    )
}

/// Notes on stderr about the baseline: what was written, findings it can never accept, entries
/// still needing a reason, and ignored and stale entries.
pub(super) fn notes(result: &Value, written: Option<usize>) {
    let summary = &result["baseline"];
    let file = plain(summary["file"].as_str().unwrap_or(""));
    if let Some(entries) = written {
        eprintln!("Wrote {entries} baseline entries to {file}.");
        let unapprovable = result["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|finding| finding["baseline_eligible"].as_bool() == Some(false));
        let unknown = unapprovable
            .clone()
            .filter(|f| unknown_iam_recipient(f))
            .count();
        match unknown {
            0 => {}
            1 => eprintln!("1 finding was not written: the IAM policy recipient is unknown. Resolve the recipient before approving this finding."),
            n => eprintln!("{n} findings were not written: the IAM policy recipients are unknown. Resolve the recipients before approving these findings."),
        }
        match unapprovable.count() - unknown {
            0 => {}
            1 => eprintln!("1 finding was not written: public resource policies cannot be baseline-approved and are always shown."),
            n => eprintln!("{n} findings were not written: public resource policies cannot be baseline-approved and are always shown."),
        }
    }
    match summary["needs_reason"].as_u64().unwrap_or(0) {
        0 => {}
        1 => eprintln!("1 finding is in the baseline without a reason, so it still counts; add a reason to accept it."),
        n => eprintln!("{n} findings are in the baseline without a reason, so they still count; add a reason to accept them."),
    }
    let ignored = summary["ignored"].as_array().into_iter().flatten();
    let unknown = ignored.clone().filter(|e| unknown_iam_recipient(e)).count();
    match unknown {
        0 => {}
        1 => eprintln!("1 baseline entry is ignored because the IAM policy recipient is unknown (see --json)."),
        n => eprintln!("{n} baseline entries are ignored because the IAM policy recipients are unknown (see --json)."),
    }
    match ignored.count() - unknown {
        0 => {}
        1 => eprintln!("1 baseline entry is ignored: it names a public resource policy, which cannot be baseline-approved; remove it (see --json)."),
        n => eprintln!("{n} baseline entries are ignored: they name public resource policies, which cannot be baseline-approved; remove them (see --json)."),
    }
    match summary["stale"].as_array().map_or(0, Vec::len) {
        0 => {}
        1 => eprintln!(
            "1 baseline entry matches no finding (stale); remove it once checked (see --json)."
        ),
        n => eprintln!(
            "{n} baseline entries match no finding (stale); remove them once checked (see --json)."
        ),
    }
}
