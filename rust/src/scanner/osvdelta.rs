//! Delta refresh of the offline advisory database (`vorda db update --delta`).
//!
//! OSV lists every changed advisory, newest first, in `<Ecosystem>/modified_id.csv`
//! (osv.dev docs, "Downloading recent changes"). A delta reads that list back to the last
//! change the index holds, downloads only the advisories changed since, and applies them
//! to the live index in one SQLite transaction. The full export (`osvdb::refresh`) stays
//! the path for a missing index, a gap too large for a delta, and the periodic reconcile;
//! a delta never starts one. A scan still dates the index by its full export.
//!
//! Every record is untrusted input under the full build's bounds. A change that cannot be
//! read yet holds the cursor, so the next delta reads it again. Requests carry only public
//! object names. Not covered: a record OSV deletes outright, or one that stops affecting
//! this ecosystem, leaves that ecosystem's change list, so only the full export drops it.
use super::osvdb::{self, Failure, MAX_DEPTH, MAX_INDEX_BYTES, MAX_RECORD_BYTES, NAMES};
use super::string;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// OSV's bucket through the GCS JSON API. The export host answers from an edge cache up
/// to an hour old; these answers are not cached, so a change is seen once OSV writes it.
pub const OBJECTS: &str = "https://storage.googleapis.com/storage/v1/b/osv-vulnerabilities/o";
/// Advisories one delta downloads one by one; past this, it asks for the full export.
pub const MAX_CHANGES: usize = 5_000;
/// Bytes of the change list read per request, and in all.
const CHUNK: u64 = 64 << 10;
const MAX_LIST_BYTES: u64 = 8 << 20;
/// Changes listed up to this long before the newest one applied are read again, in case
/// the list gains an older entry late. Ones already held are skipped without a download.
const OVERLAP_SECONDS: f64 = 48.0 * 3_600.0;
/// How much earlier than OSV's last write of its change lists a complete delta dates the
/// index, since one ecosystem's list may be written just after that.
const EXPORT_LAG_SECONDS: f64 = 3_600.0;
/// Wall time for one request and for one ecosystem's delta.
const REQUEST_SECONDS: u64 = 60;
const DELTA_SECONDS: u64 = 600;

enum Stop {
    Full(String),
    Failed(Failure),
}

impl From<Failure> for Stop {
    fn from(f: Failure) -> Self {
        Stop::Failed(f)
    }
}

fn transient(e: impl std::fmt::Display) -> Stop {
    Stop::Failed(Failure::Transient(e.to_string()))
}

fn unreadable(why: String) -> Stop {
    Stop::Failed(Failure::Unreadable(why))
}

/// An RFC 3339 UTC time as a key that sorts in time order (nine fraction digits), or None.
pub fn time_key(text: &str) -> Option<String> {
    let (head, rest) = (text.get(..19)?, text.get(19..)?);
    let shape = head.bytes().enumerate().all(|(i, c)| match i {
        4 | 7 => c == b'-',
        10 => c == b'T',
        13 | 16 => c == b':',
        _ => c.is_ascii_digit(),
    });
    let n = |r: std::ops::Range<usize>| head[r].parse::<u32>().unwrap_or(99);
    if !shape
        || !(1..=12).contains(&n(5..7))
        || !(1..=31).contains(&n(8..10))
        || n(11..13) > 23
        || n(14..16) > 59
        || n(17..19) > 60
    {
        return None;
    }
    let digits = match rest.strip_suffix('Z')? {
        "" => "",
        fraction => fraction.strip_prefix('.').filter(|d| !d.is_empty())?,
    };
    if digits.len() > 9 || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(format!("{head}.{digits:0<9}Z"))
}

/// The `time_key` of `seconds` since the Unix epoch, whole seconds.
pub fn key_at(seconds: f64) -> String {
    time_key(&super::outputs::timestamp_at(seconds)).unwrap_or_default()
}

fn now_key() -> String {
    key_at(super::now())
}

/// Seconds since the Unix epoch of a `time_key`.
pub(crate) fn seconds(key: &str) -> f64 {
    let n = |r: std::ops::Range<usize>| key[r].parse::<i64>().unwrap_or(0);
    let (m, d) = (n(5..7), n(8..10));
    let y = n(0..4) - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let days =
        era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + (153 * mp + 2) / 5 + d - 1 - 719_468;
    (days * 86_400 + n(11..13) * 3_600 + n(14..16) * 60 + n(17..19)) as f64 + n(20..29) as f64 / 1e9
}

/// Where the change lists and records are read from.
enum Source {
    Remote {
        base: String,
        client: reqwest::blocking::Client,
    },
    Mirror(PathBuf),
}

/// One version of a change list, and when OSV wrote it.
struct Listing {
    version: String,
    updated: f64,
}

impl Source {
    fn new(from: Option<&Path>) -> Result<Self, Failure> {
        Self::at(from, OBJECTS)
    }

    fn at(from: Option<&Path>, base: &str) -> Result<Self, Failure> {
        Ok(match from {
            Some(dir) => Source::Mirror(dir.into()),
            None => Source::Remote {
                base: base.into(),
                client: reqwest::blocking::Client::builder()
                    .min_tls_version(reqwest::tls::Version::TLS_1_2)
                    .timeout(Duration::from_secs(REQUEST_SECONDS))
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .map_err(|e| Failure::Transient(e.to_string()))?,
            },
        })
    }

    fn url(base: &str, object: &str) -> String {
        format!("{base}/{}", object.replace('/', "%2F"))
    }

    /// GET with an optional byte range. Returns the status, the Content-Range header and,
    /// for a success, the body (at most `max` bytes, else the object is unreadable).
    fn get(
        client: &reqwest::blocking::Client,
        url: &str,
        range: Option<(u64, u64)>,
        max: u64,
    ) -> Result<(u16, Option<String>, Vec<u8>), Failure> {
        let mut request = client.get(url).header("User-Agent", "vorda/0.1");
        if let Some((first, last)) = range {
            request = request.header("Range", format!("bytes={first}-{last}"));
        }
        let response = request
            .send()
            .map_err(|e| Failure::Transient(format!("{e}: {url}")))?;
        let status = response.status().as_u16();
        let content_range = response
            .headers()
            .get("content-range")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let mut body = Vec::new();
        if response.status().is_success() {
            response
                .take(max + 1)
                .read_to_end(&mut body)
                .map_err(|e| Failure::Transient(format!("download failed: {e}: {url}")))?;
            if body.len() as u64 > max {
                return Err(Failure::Unreadable(format!(
                    "{url} is over its {max}-byte bound"
                )));
            }
        }
        Ok((status, content_range, body))
    }

    fn describe(&self, object: &str) -> String {
        match self {
            Source::Remote { base, .. } => Self::url(base, object),
            Source::Mirror(dir) => dir.join(object).to_string_lossy().into_owned(),
        }
    }

    fn listing(&self, object: &str) -> Result<Listing, Failure> {
        match self {
            Source::Remote { base, client } => {
                let url = format!("{}?fields=generation,updated", Self::url(base, object));
                let (status, _, body) = Self::get(client, &url, None, 64 << 10)?;
                if !(200..300).contains(&status) {
                    return Err(Failure::Transient(format!("HTTP Error {status}: {url}")));
                }
                let meta: Value = serde_json::from_slice(&body)
                    .map_err(|e| Failure::Transient(format!("{url}: {e}")))?;
                let version = string(&meta, "generation");
                let updated = time_key(string(&meta, "updated")).map(|k| seconds(&k));
                match updated {
                    Some(updated)
                        if !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit()) =>
                    {
                        Ok(Listing {
                            version: version.into(),
                            updated: updated.min(super::now()),
                        })
                    }
                    _ => Err(Failure::Transient(format!(
                        "{url} did not give a version and write time"
                    ))),
                }
            }
            Source::Mirror(dir) => {
                let path = dir.join(object);
                let meta = std::fs::metadata(&path).map_err(|e| {
                    Failure::Transient(format!("cannot read {}: {e}", path.display()))
                })?;
                let at = meta
                    .modified()
                    .ok()
                    .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
                    .ok_or_else(|| {
                        Failure::Transient(format!(
                            "{} has no usable modification time",
                            path.display()
                        ))
                    })?;
                Ok(Listing {
                    version: format!("{}:{}", at.as_nanos(), meta.len()),
                    updated: at.as_secs_f64().min(super::now()),
                })
            }
        }
    }

    /// Up to `CHUNK` bytes of one version of a change list from `start`, and whether the
    /// list ends there.
    fn read_list(
        &self,
        object: &str,
        version: &str,
        start: u64,
    ) -> Result<(Vec<u8>, bool), Failure> {
        match self {
            Source::Remote { base, client } => {
                let url = format!("{}?alt=media&generation={version}", Self::url(base, object));
                let (status, range, body) = Self::get(
                    client,
                    &url,
                    Some((start, start + CHUNK - 1)),
                    MAX_LIST_BYTES,
                )?;
                match status {
                    206 => {
                        let total = range
                            .as_deref()
                            .and_then(|r| r.strip_prefix(&format!("bytes {start}-")))
                            .and_then(|r| r.rsplit_once('/'))
                            .and_then(|(_, t)| t.parse::<u64>().ok())
                            .ok_or_else(|| {
                                Failure::Transient(format!(
                                    "{url}: partial answer for another range or without a size"
                                ))
                            })?;
                        let end = start + body.len() as u64 >= total;
                        Ok((body, end))
                    }
                    // A server that ignores the range sends the whole list.
                    200 => Ok((
                        body.get(start as usize..).unwrap_or_default().to_vec(),
                        true,
                    )),
                    // Past the end of a list already read; at its start it is not a list.
                    416 if start > 0 => Ok((Vec::new(), true)),
                    404 => Err(Failure::Transient(format!(
                        "the change list was replaced while being read: {url}"
                    ))),
                    _ => Err(Failure::Transient(format!("HTTP Error {status}: {url}"))),
                }
            }
            Source::Mirror(dir) => {
                let path = dir.join(object);
                let fail = |e: std::io::Error| {
                    Failure::Transient(format!("cannot read {}: {e}", path.display()))
                };
                let mut file = File::open(&path).map_err(fail)?;
                let len = file.metadata().map_err(fail)?.len();
                file.seek(SeekFrom::Start(start)).map_err(fail)?;
                let mut body = Vec::new();
                file.take(CHUNK).read_to_end(&mut body).map_err(fail)?;
                Ok((body.clone(), start + body.len() as u64 >= len))
            }
        }
    }

    /// One advisory as OSV publishes it, or None when it is not there (yet).
    fn record(&self, ecosystem: &str, id: &str) -> Result<Option<Vec<u8>>, Failure> {
        let object = format!("{ecosystem}/{id}.json");
        match self {
            Source::Remote { base, client } => {
                let url = format!("{}?alt=media", Self::url(base, &object));
                match Self::get(client, &url, None, MAX_RECORD_BYTES)? {
                    (404, _, _) => Ok(None),
                    (200, _, body) => Ok(Some(body)),
                    (status, _, _) => {
                        Err(Failure::Transient(format!("HTTP Error {status}: {url}")))
                    }
                }
            }
            Source::Mirror(dir) => {
                let path = dir.join(&object);
                match super::input::read_regular(&path, None, MAX_RECORD_BYTES, false) {
                    Ok(bytes) => Ok(Some(bytes)),
                    Err(_) if !path.exists() => Ok(None),
                    Err(e) => Err(Failure::Unreadable(format!("{}: {e}", path.display()))),
                }
            }
        }
    }
}

/// When OSV last wrote its change list for all ecosystems. Read once per update, before
/// any ecosystem's own list, so that each list read after it is at least this current.
pub struct Heartbeat(Option<f64>);

pub fn heartbeat(from: Option<&Path>) -> Heartbeat {
    Heartbeat(
        Source::new(from)
            .and_then(|s| s.listing("modified_id.csv"))
            .ok()
            .map(|l| l.updated),
    )
}

/// Make sure no half-finished delta commit is left beside an index: a writer rolls back a
/// hot journal when it opens the file. Called before a full refresh replaces the index,
/// since SQLite would replay an old journal into the new file.
pub fn recover(index: &Path) -> Result<(), String> {
    let mut journal = index.as_os_str().to_owned();
    journal.push("-journal");
    let journal = PathBuf::from(journal);
    if !journal.exists() {
        return Ok(());
    }
    // A journal whose index was deleted has nothing to restore, but would be replayed.
    if !index.exists() {
        return std::fs::remove_file(&journal)
            .map_err(|e| format!("could not remove {}: {e}", journal.display()));
    }
    Connection::open_with_flags(index, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .and_then(|db| db.execute_batch("BEGIN IMMEDIATE; ROLLBACK;"))
        .map_err(|e| format!("could not recover the index after an interrupted delta: {e}"))?;
    match std::fs::metadata(&journal) {
        Ok(m) if m.len() > 0 => Err(format!(
            "an interrupted delta left {} in place; the current index is kept",
            journal.display()
        )),
        _ => Ok(()),
    }
}

/// Try a delta for one ecosystem's index: one line of JSON for `update`, and the OSV names
/// of the packages the applied changes touch, before or after the change.
pub(super) fn refresh(
    root: &Path,
    ecosystem: &str,
    from: Option<&Path>,
    heartbeat: &Heartbeat,
) -> (Value, BTreeSet<String>) {
    refresh_at(root, ecosystem, from, heartbeat, OBJECTS)
}

fn refresh_at(
    root: &Path,
    ecosystem: &str,
    from: Option<&Path>,
    heartbeat: &Heartbeat,
    base: &str,
) -> (Value, BTreeSet<String>) {
    let line = match delta(root, ecosystem, from, heartbeat, base) {
        Ok(done) => return done,
        Err(Stop::Full(why)) => json!({
            "ecosystem":ecosystem,
            "outcome":"needs-full",
            "error":format!("{why}; run `vorda db update` to load the full export")
        }),
        Err(Stop::Failed(Failure::Transient(why))) => {
            json!({"ecosystem":ecosystem,"outcome":"kept-previous","error":why})
        }
        Err(Stop::Failed(Failure::Unreadable(why))) => json!({
            "ecosystem":ecosystem,
            "outcome":"kept-previous",
            "error":format!("OSV's change list could not be read ({why}); no changes were applied")
        }),
    };
    (line, BTreeSet::new())
}

/// A change to apply: the record's own modified time and, unless it is withdrawn, the
/// compacted record with the package names it affects in this ecosystem.
struct Change {
    id: String,
    modified: String,
    put: Option<(Value, BTreeMap<String, Option<String>>)>,
}

/// The changes listed at or after `stop` seconds, newest first, each id once.
fn changes(
    source: &Source,
    list: &str,
    version: &str,
    stop: f64,
    deadline: Instant,
) -> Result<Vec<(String, String)>, Stop> {
    let (mut changes, mut ids) = (Vec::new(), BTreeSet::new());
    let (mut offset, mut carry) = (0u64, Vec::<u8>::new());
    loop {
        if Instant::now() > deadline {
            return Err(Stop::Full(format!(
                "downloading changes took longer than {DELTA_SECONDS} seconds"
            )));
        }
        if offset >= MAX_LIST_BYTES {
            return Err(Stop::Full(format!(
                "reading the change list exceeded the {MAX_LIST_BYTES}-byte delta limit"
            )));
        }
        let (chunk, end) = source.read_list(list, version, offset)?;
        if chunk.is_empty() && !end {
            return Err(transient(format!(
                "the change list ended early: {}",
                source.describe(list)
            )));
        }
        offset += chunk.len() as u64;
        carry.extend(chunk);
        let mut lines: Vec<&[u8]> = carry.split(|b| *b == b'\n').collect();
        let tail = if end {
            Vec::new()
        } else {
            lines.pop().unwrap_or_default().to_vec()
        };
        for raw in lines {
            let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
            if raw.is_empty() {
                continue;
            }
            let text = std::str::from_utf8(raw)
                .map_err(|_| unreadable("the change list is not text".into()))?;
            let (time, id) = text
                .split_once(',')
                .ok_or_else(|| unreadable(format!("change list line {text:?}")))?;
            let key = time_key(time)
                .filter(|_| osvdb::valid_id(id))
                .ok_or_else(|| unreadable(format!("change list line {text:?}")))?;
            if seconds(&key) < stop {
                return Ok(changes);
            }
            if ids.insert(id.to_owned()) {
                changes.push((key, id.to_owned()));
            }
        }
        carry = tail;
        if end {
            return Ok(changes);
        }
    }
}

fn delta(
    root: &Path,
    ecosystem: &str,
    from: Option<&Path>,
    heartbeat: &Heartbeat,
    base: &str,
) -> Result<(Value, BTreeSet<String>), Stop> {
    let deadline = Instant::now() + Duration::from_secs(DELTA_SECONDS);
    let path = osvdb::index_path(root, ecosystem);
    if osvdb::marker_path(root, ecosystem).exists() {
        return Err(Stop::Full("the last full export could not be read".into()));
    }
    if !path.is_file() {
        return Err(Stop::Full("there is no local index yet".into()));
    }
    let mut db =
        Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(transient)?;
    db.busy_timeout(Duration::from_secs(10))
        .map_err(transient)?;
    db.execute_batch(&format!(
        "PRAGMA max_page_count={};",
        MAX_INDEX_BYTES / 4096
    ))
    .map_err(transient)?;
    let meta = |key: &str| -> Value {
        db.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| {
            r.get::<_, String>(0)
        })
        .optional()
        .ok()
        .flatten()
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or(Value::Null)
    };
    if meta("ecosystem") != ecosystem || meta("names") != NAMES {
        return Err(Stop::Full("the index was built by an older version".into()));
    }
    if meta("bad_count").as_u64() != Some(0) {
        return Err(Stop::Full("the index contains unreadable records".into()));
    }
    let Some(cursor) = meta("delta_cursor").as_str().and_then(time_key) else {
        return Err(Stop::Full("the index predates delta updates".into()));
    };
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS seen(id TEXT PRIMARY KEY, modified TEXT NOT NULL);",
    )
    .map_err(transient)?;
    let held_fresh = meta("delta_fresh").as_f64().unwrap_or(0.0);
    let source = Source::at(from, base)?;
    let list = format!("{ecosystem}/modified_id.csv");
    let listing = source.listing(&list)?;
    // The index is as current as this list, or as OSV's last write of all its lists less
    // the time one list may lag it.
    let fresh = heartbeat
        .0
        .map_or(listing.updated, |at| {
            listing.updated.max(at - EXPORT_LAG_SECONDS)
        })
        .min(super::now())
        .max(held_fresh);
    let line = |outcome: &str, records: Value, fresh: Option<f64>| json!({"ecosystem":ecosystem,"outcome":outcome,"records":records,"changes_applied_through":fresh.map(super::outputs::timestamp_at),"source_url":source.describe(&list)});
    if meta("delta_version") == listing.version.as_str() {
        set_meta(&db, "delta_fresh", json!(fresh)).map_err(transient)?;
        return Ok((
            line("unchanged", meta("records"), Some(fresh)),
            BTreeSet::new(),
        ));
    }

    let listed = changes(
        &source,
        &list,
        &listing.version,
        seconds(&cursor) - OVERLAP_SECONDS,
        deadline,
    )?;
    // Download what the index does not hold yet. A change that is missing, older than the
    // list says, or unreadable is not applied and holds the cursor.
    let (mut apply, mut pending, mut bad) = (Vec::new(), Vec::<String>::new(), Vec::new());
    let mut downloads = 0;
    for (key, id) in &listed {
        if held(&db, id).map_err(transient)?.as_deref() >= Some(key.as_str()) {
            continue;
        }
        downloads += 1;
        if downloads > MAX_CHANGES {
            return Err(Stop::Full(format!(
                "more than {MAX_CHANGES} advisories changed since the last update"
            )));
        }
        if Instant::now() > deadline {
            return Err(Stop::Full(format!(
                "downloading changes took longer than {DELTA_SECONDS} seconds"
            )));
        }
        let bytes = match source.record(ecosystem, id) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                pending.push(key.clone());
                continue;
            }
            Err(Failure::Unreadable(why)) => {
                pending.push(key.clone());
                bad.push(why);
                continue;
            }
            Err(failure) => return Err(failure.into()),
        };
        let parsed = (|| -> Result<Option<Change>, String> {
            let record: Value =
                serde_json::from_slice(&bytes).map_err(|e| format!("{id} is not JSON: {e}"))?;
            if osvdb::depth(&record) > MAX_DEPTH {
                return Err(format!("{id} nests deeper than {MAX_DEPTH} levels"));
            }
            if string(&record, "id") != id {
                return Err(format!("{id} holds another id"));
            }
            let modified = time_key(string(&record, "modified"))
                .ok_or_else(|| format!("{id} has no valid modified time"))?;
            // An older copy than the list names: the new one is not readable yet.
            if modified < *key {
                return Ok(None);
            }
            let withdrawn = record
                .get("withdrawn")
                .is_some_and(|w| !w.is_null() && w != false);
            let put = if withdrawn {
                None
            } else {
                Some(osvdb::compact(&record, ecosystem)?)
            };
            Ok(Some(Change {
                id: id.clone(),
                modified,
                put,
            }))
        })();
        match parsed {
            Ok(Some(change)) => apply.push(change),
            Ok(None) => pending.push(key.clone()),
            Err(why) => {
                pending.push(key.clone());
                bad.push(why);
            }
        }
    }

    let tx = db.transaction().map_err(transient)?;
    let (mut changed, mut removed) = (0u64, 0u64);
    let mut touched = BTreeSet::new();
    for c in &apply {
        let before = tx
            .prepare_cached("SELECT name FROM package WHERE id = ?1")
            .and_then(|mut s| {
                s.query_map([&c.id], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .map_err(transient)?;
        touched.extend(before);
        tx.execute("DELETE FROM package WHERE id = ?1", [&c.id])
            .and_then(|_| tx.execute("DELETE FROM record WHERE id = ?1", [&c.id]))
            .and_then(|_| {
                tx.execute(
                    "INSERT OR REPLACE INTO seen(id, modified) VALUES(?1, ?2)",
                    params![c.id, c.modified],
                )
            })
            .map_err(transient)?;
        match &c.put {
            // A record that no longer affects this ecosystem leaves its index.
            Some((compact, names)) if !names.is_empty() => {
                tx.execute(
                    "INSERT INTO record(id, json) VALUES(?1, ?2)",
                    params![c.id, compact.to_string()],
                )
                .map_err(transient)?;
                for (name, problem) in names {
                    touched.insert(name.clone());
                    tx.execute(
                        "INSERT OR REPLACE INTO package(name, id, problem) VALUES(?1, ?2, ?3)",
                        params![name, c.id, problem],
                    )
                    .map_err(transient)?;
                }
                changed += 1;
            }
            _ => removed += 1,
        }
    }
    let records: u64 = tx
        .query_row("SELECT COUNT(*) FROM record", [], |r| r.get(0))
        .map_err(transient)?;
    set_meta(&tx, "records", json!(records)).map_err(transient)?;
    let complete = pending.is_empty();
    let next = match pending.iter().min() {
        Some(oldest) => oldest.clone(),
        None => listed
            .first()
            .map_or(cursor.clone(), |(k, _)| k.clone().max(cursor)),
    };
    // A change dated in the future must not move the cursor past changes still to come.
    let next = next.min(now_key());
    set_meta(&tx, "delta_cursor", json!(next)).map_err(transient)?;
    if complete {
        set_meta(&tx, "delta_version", json!(listing.version)).map_err(transient)?;
        set_meta(&tx, "delta_fresh", json!(fresh)).map_err(transient)?;
    }
    tx.commit().map_err(transient)?;
    let mut out = line(
        if complete {
            "applied"
        } else {
            "applied-partial"
        },
        json!(records),
        if complete {
            Some(fresh)
        } else {
            (held_fresh > 0.0).then_some(held_fresh)
        },
    );
    out["changed"] = json!(changed);
    out["removed"] = json!(removed);
    if !complete {
        out["pending"] = json!(pending.len());
        let mut why = format!(
            "{} changed advisories could not be read from OSV yet; the next update will retry them",
            pending.len()
        );
        if let Some(first) = bad.first() {
            why.push_str(&format!(" ({} unreadable: {first})", bad.len()));
        }
        out["error"] = json!(why);
    }
    Ok((out, touched))
}

/// The modified time of the copy of `id` the index holds: from an earlier delta, else
/// from the record the full export loaded.
fn held(db: &Connection, id: &str) -> rusqlite::Result<Option<String>> {
    if let Some(m) = db
        .query_row("SELECT modified FROM seen WHERE id = ?1", [id], |r| {
            r.get::<_, String>(0)
        })
        .optional()?
    {
        return Ok(Some(m));
    }
    let json: Option<String> = db
        .query_row("SELECT json FROM record WHERE id = ?1", [id], |r| r.get(0))
        .optional()?;
    Ok(json
        .and_then(|j| serde_json::from_str::<Value>(&j).ok())
        .and_then(|r| time_key(string(&r, "modified"))))
}

fn set_meta(db: &Connection, key: &str, value: Value) -> rusqlite::Result<usize> {
    db.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES(?1, ?2)",
        params![key, value.to_string()],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_keys_sort_in_time_order() {
        let a = time_key("2026-11-26T13:30:04Z").unwrap();
        let b = time_key("2026-11-26T13:30:04.5Z").unwrap();
        let c = time_key("2026-11-26T13:30:04.920504367Z").unwrap();
        assert!(a < b && b < c, "{a} {b} {c}");
        assert_eq!(a, "2026-11-26T13:30:04.000000000Z");
        for bad in [
            "2026-11-26",
            "2026-11-26T13:30:04",
            "2026-11-26T13:30:04+01:00",
            "2026-13-26T13:30:04Z",
            "2026-11-26T13:30:04.Z",
            "2026-11-26T13:30:04.1234567890Z",
        ] {
            assert_eq!(time_key(bad), None, "{bad}");
        }
        assert_eq!(
            seconds(&time_key("1970-01-02T00:00:01.5Z").unwrap()),
            86_401.5
        );
        assert_eq!(
            seconds(&time_key("2026-11-26T16:48:24Z").unwrap()),
            1_795_711_704.0
        );
    }

    /// A loopback stand-in for the GCS JSON API: answers each request from `answer`
    /// and records the request lines and Range headers it saw.
    fn serve(
        answer: impl Fn(&str, Option<&str>) -> (u16, Vec<(String, String)>, Vec<u8>) + Send + 'static,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{BufRead, BufReader, Write};
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}/o", server.local_addr().unwrap());
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for stream in server.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                let mut range = None;
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    if header.trim().is_empty() {
                        break;
                    }
                    if let Some(v) = header.to_lowercase().strip_prefix("range:") {
                        range = Some(v.trim().to_owned());
                    }
                }
                let target = first.split_whitespace().nth(1).unwrap_or("").to_owned();
                log.lock()
                    .unwrap()
                    .push(format!("{target} {}", range.as_deref().unwrap_or("-")));
                let (status, headers, body) = answer(&target, range.as_deref());
                let mut out = stream;
                let mut head = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                for (k, v) in headers {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                head.push_str("\r\n");
                let _ = out.write_all(head.as_bytes());
                let _ = out.write_all(&body);
            }
        });
        (base, seen)
    }

    fn index(root: &Path, cursor: &str) {
        let db = Connection::open(osvdb::index_path(root, "npm")).unwrap();
        db.execute_batch(
            "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE record(id TEXT PRIMARY KEY, json TEXT NOT NULL);
             CREATE TABLE package(name TEXT NOT NULL, id TEXT NOT NULL, problem TEXT, UNIQUE(name, id));",
        )
        .unwrap();
        for (k, v) in [
            ("ecosystem", json!("npm")),
            ("names", json!(NAMES)),
            ("bad_count", json!(0)),
            ("fetched", json!(super::super::now() - 3600.0)),
            ("records", json!(0)),
            ("delta_cursor", json!(cursor)),
        ] {
            set_meta(&db, k, v).unwrap();
        }
    }

    /// Reads the change list in ranged chunks of the version the metadata names, stops at
    /// the cursor, fetches only the new record, and skips everything when the version
    /// has not changed since.
    #[test]
    fn remote_delta_reads_ranges_of_one_version_and_stops_at_the_cursor() {
        let tmp = tempfile::tempdir().unwrap();
        index(tmp.path(), "2026-11-20T00:00:00Z");
        // Enough older lines that the list spans several chunks.
        let mut list = String::from("2026-11-26T13:30:04.9Z,GHSA-new-0001\n");
        for i in 0..4000 {
            list.push_str(&format!("2026-11-01T00:00:00Z,GHSA-old-{i:04}\n"));
        }
        let list = list.into_bytes();
        let total = list.len();
        assert!(total as u64 > CHUNK);
        let record = json!({"id":"GHSA-new-0001","modified":"2026-11-26T13:30:04.9Z","affected":[{"package":{"ecosystem":"npm","name":"left-pad"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.1"}]}]}]});
        let (base, seen) = serve(move |target, range| {
            if target.ends_with("?fields=generation,updated") {
                let body = json!({"generation":"17","updated":"2026-11-26T13:33:16.962Z"});
                return (200, vec![], body.to_string().into_bytes());
            }
            if target.contains("modified_id.csv?alt=media&generation=17") {
                let (a, b) = range
                    .and_then(|r| r.strip_prefix("bytes="))
                    .and_then(|r| r.split_once('-'))
                    .map(|(a, b)| (a.parse::<usize>().unwrap(), b.parse::<usize>().unwrap()))
                    .unwrap();
                let b = b.min(total - 1);
                let header = ("Content-Range".to_owned(), format!("bytes {a}-{b}/{total}"));
                return (206, vec![header], list[a..=b].to_vec());
            }
            if target.ends_with("npm%2FGHSA-new-0001.json?alt=media") {
                return (200, vec![], record.to_string().into_bytes());
            }
            (404, vec![], Vec::new())
        });
        let beat = Heartbeat(None);
        let (line, touched) = refresh_at(tmp.path(), "npm", None, &beat, &base);
        assert_eq!(line["outcome"], "applied", "{line}");
        assert_eq!(line["changed"], 1);
        assert_eq!(touched, BTreeSet::from(["left-pad".to_owned()]));
        let requests = seen.lock().unwrap().clone();
        assert!(
            requests.iter().all(|r| !r.contains("GHSA-old")),
            "{requests:?}"
        );
        // The cursor line sits in the first chunk: one ranged read is enough.
        let reads: Vec<_> = requests
            .iter()
            .filter(|r| r.contains("generation=17"))
            .collect();
        assert_eq!(
            reads,
            [&format!(
                "/o/npm%2Fmodified_id.csv?alt=media&generation=17 bytes=0-{}",
                CHUNK - 1
            )]
        );
        let db = Connection::open(osvdb::index_path(tmp.path(), "npm")).unwrap();
        let name: String = db
            .query_row(
                "SELECT name FROM package WHERE id = 'GHSA-new-0001'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(name, "left-pad");

        // Same version again: metadata only.
        seen.lock().unwrap().clear();
        let (line, touched) = refresh_at(tmp.path(), "npm", None, &beat, &base);
        assert_eq!(line["outcome"], "unchanged", "{line}");
        assert!(touched.is_empty());
        assert_eq!(seen.lock().unwrap().len(), 1);
    }
}
