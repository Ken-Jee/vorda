//! FIRST's daily EPSS scores in the offline advisory database, so offline findings carry the
//! same exploit-likelihood score, and the same priority, as online ones.
//!
//! The file is untrusted input: its size, its row count and every row are checked, and a file
//! that fails any check leaves the previous scores in place.
use super::feeds::EPSS;
use super::osvdb::{client, duration, min_rows, modified};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde_json::{json, Value};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};

/// The daily file of every scored CVE that FIRST's EPSS page links to.
pub const SOURCE: &str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";
/// The same file in a mirror folder, under the name FIRST gives it.
pub const MIRROR_FILE: &str = "epss_scores-current.csv.gz";
const FILE: &str = "epss.sqlite";
const MAX_GZ_BYTES: u64 = 32 << 20;
const MAX_CSV_BYTES: u64 = 128 << 20;
const MAX_ROWS: u64 = 4_000_000;
/// About half the rows of the late-2026 file (413,901), or `VORDA_ADVISORY_DB_MIN_ENTRIES`.
const MIN_ROWS: u64 = 200_000;
const MISSING: &str =
    "the EPSS scores are not in the local advisory database; run `vorda db update`";

const OVER: &str = "the EPSS file is over its size bound";

fn path(root: &Path) -> PathBuf {
    root.join(FILE)
}

/// What a successful refresh loaded, for the `vorda db update` line.
pub struct Loaded {
    pub fetched_at: String,
    pub source_url: String,
    pub checked: f64,
    pub rows: u64,
    pub score_date: String,
}

/// Download (or copy from a mirror folder) the EPSS file, check it and replace the saved
/// scores. Err is why the previous scores were kept.
pub fn refresh(root: &Path, from: Option<&Path>) -> Result<Loaded, String> {
    let (gz, source_url, checked) = match from {
        Some(dir) => {
            let file = dir.join(MIRROR_FILE);
            let bytes = super::input::read_regular(&file, None, MAX_GZ_BYTES, false)
                .map_err(|e| format!("cannot read {}: {e}", file.display()))?;
            // As old as the mirror's file, not the time of this copy.
            let checked = fs::metadata(&file)
                .ok()
                .and_then(|m| modified(&m))
                .ok_or_else(|| format!("{} has no usable modification time", file.display()))?;
            (bytes, file.to_string_lossy().into_owned(), checked)
        }
        None => {
            let response = client(120)
                .map_err(|_| "cannot build HTTP client".to_owned())?
                .get(SOURCE)
                .header("User-Agent", "vorda/0.1")
                .send()
                .map_err(|e| format!("{e}: {SOURCE}"))?;
            if !response.status().is_success() {
                return Err(format!(
                    "HTTP Error {}: {SOURCE}",
                    response.status().as_u16()
                ));
            }
            let mut bytes = Vec::new();
            response
                .take(MAX_GZ_BYTES + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| format!("{e}: {SOURCE}"))?;
            // A mirror file is bounded when it is read.
            if bytes.len() as u64 > MAX_GZ_BYTES {
                return Err(OVER.into());
            }
            (bytes, SOURCE.to_owned(), super::now())
        }
    };
    let csv = unpack(&gz, MAX_CSV_BYTES)?;
    let (score_date, model, rows) = parse(&csv)?;
    let floor = min_rows(MIN_ROWS);
    if (rows.len() as u64) < floor {
        return Err(format!(
            "the EPSS file has {} scores, fewer than the {floor} a complete file holds; the saved scores are kept",
            rows.len()
        ));
    }
    let id = uuid::Uuid::new_v4();
    let built = root.join(format!(".build-epss-{id}.sqlite"));
    let fetched_at = super::outputs::timestamp_at(checked);
    let written = (|| -> rusqlite::Result<()> {
        let mut db = Connection::open(&built)?;
        db.execute_batch(
            "PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
             CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE score(cve TEXT PRIMARY KEY, epss REAL NOT NULL) WITHOUT ROWID;",
        )?;
        let tx = db.transaction()?;
        {
            let mut insert =
                tx.prepare("INSERT OR REPLACE INTO score(cve, epss) VALUES(?1, ?2)")?;
            for (cve, score) in &rows {
                insert.execute(params![cve, score])?;
            }
            let meta = json!({"source_url":source_url,"fetched_at":fetched_at,"checked":checked,"score_date":score_date,"model_version":model,"rows":rows.len()});
            for (key, value) in meta.as_object().into_iter().flatten() {
                tx.execute(
                    "INSERT INTO meta(key, value) VALUES(?1, ?2)",
                    params![key, value.to_string()],
                )?;
            }
        }
        tx.commit()?;
        db.close().map_err(|(_, e)| e)
    })();
    let replaced = written
        .map_err(|e| format!("could not build the EPSS index: {e}"))
        .and_then(|()| {
            fs::rename(&built, path(root))
                .map_err(|e| format!("could not replace the EPSS index: {e}"))
        });
    if replaced.is_err() {
        let _ = fs::remove_file(&built);
    }
    replaced?;
    Ok(Loaded {
        fetched_at,
        source_url,
        checked,
        rows: rows.len() as u64,
        score_date,
    })
}

/// The gzip file's text, or Err when it is not gzip text or unpacks to over `max` bytes.
fn unpack(gz: &[u8], max: u64) -> Result<String, String> {
    let mut csv = String::new();
    flate2::read::GzDecoder::new(gz)
        .take(max + 1)
        .read_to_string(&mut csv)
        .map_err(|e| format!("the EPSS file is not readable gzip text: {e}"))?;
    if csv.len() as u64 > max {
        return Err(OVER.into());
    }
    Ok(csv)
}

/// Score date, model version and (CVE, score) rows.
type Parsed<'a> = (String, String, Vec<(&'a str, f64)>);

/// The file's score date, model version and (CVE, score) rows. Any row out of form makes
/// the whole file unreadable: a partial reading would leave findings unranked silently.
fn parse(csv: &str) -> Result<Parsed<'_>, String> {
    static CVE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let cve = CVE.get_or_init(|| regex::Regex::new(r"^CVE-[0-9]{4}-[0-9]{4,}$").unwrap());
    let mut lines = csv.lines();
    let first = lines.next().unwrap_or("");
    let field = |name: &str| {
        first
            .strip_prefix('#')?
            .split(',')
            .find_map(|part| part.strip_prefix(name)?.strip_prefix(':'))
            .filter(|v| !v.is_empty() && v.len() <= 64)
            .map(str::to_owned)
    };
    let (Some(model), Some(date)) = (field("model_version"), field("score_date")) else {
        return Err("the EPSS file has no model version and score date line".into());
    };
    if lines.next() != Some("cve,epss,percentile") {
        return Err("the EPSS file has an unexpected header".into());
    }
    let mut rows = Vec::new();
    for (n, line) in lines.enumerate() {
        if rows.len() as u64 >= MAX_ROWS {
            return Err(format!("the EPSS file has over {MAX_ROWS} rows"));
        }
        let mut parts = line.split(',');
        let row = match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(id), Some(score), Some(_), None) if cve.is_match(id) => score
                .parse::<f64>()
                .ok()
                .filter(|s| (0.0..=1.0).contains(s))
                .map(|s| (id, s)),
            _ => None,
        };
        rows.push(row.ok_or_else(|| format!("the EPSS file has an unreadable row {}", n + 3))?);
    }
    Ok((date, model, rows))
}

/// The saved scores, when they are present and fresh enough for scans.
fn open(root: &Path, max_age: f64) -> Result<(Connection, Value), String> {
    let file = path(root);
    match fs::symlink_metadata(&file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(MISSING.into()),
        Err(e) => return Err(format!("cannot read the local EPSS scores: {e}")),
        Ok(m) if !m.file_type().is_file() => {
            return Err("the local EPSS scores are not a regular file".into())
        }
        Ok(_) => {}
    }
    let db = Connection::open_with_flags(&file, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("cannot open the local EPSS scores: {e}"))?;
    let _ = db.busy_timeout(Duration::from_secs(10));
    let meta = (|| -> rusqlite::Result<Value> {
        let mut statement = db.prepare("SELECT key, value FROM meta")?;
        let mut meta = json!({});
        for row in
            statement.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        {
            let (key, value) = row?;
            meta[key] = serde_json::from_str(&value).unwrap_or(Value::Null);
        }
        Ok(meta)
    })()
    .map_err(|e| format!("cannot read the local EPSS scores: {e}"))?;
    let age = (super::now() - meta["checked"].as_f64().unwrap_or(0.0)) / 3600.0;
    if !(-1.0..=max_age).contains(&age) {
        return Err(format!(
            "the local EPSS scores are {} old, over the limit of {}; run `vorda db update`",
            duration(age),
            duration(max_age)
        ));
    }
    Ok((db, meta))
}

/// The `vorda db status` line for the EPSS scores.
pub fn status(root: &Path, max_age: f64) -> Value {
    match open(root, max_age) {
        Ok((_, meta)) => {
            json!({"ecosystem":"EPSS","state":"ready","fetched_at":meta["fetched_at"],"source_url":meta["source_url"],"records":meta["rows"],"score_date":meta["score_date"]})
        }
        Err(why) => json!({"ecosystem":"EPSS","state":"unknown","error":why}),
    }
}

/// Answer an EPSS API query (`EPSS?cve=A,B,...`) from the saved scores, as a fetched API
/// body: a CVE with no score is absent from `data`, as online.
pub fn lookup(root: &Path, max_age: f64, url: &str) -> Result<Value, String> {
    let list = url
        .strip_prefix(EPSS)
        .and_then(|rest| rest.strip_prefix("?cve="))
        .ok_or_else(|| format!("not an EPSS query: {url}"))?;
    let (db, meta) = open(root, max_age)?;
    let mut statement = db
        .prepare("SELECT epss FROM score WHERE cve = ?1")
        .map_err(|e| format!("cannot read the local EPSS scores: {e}"))?;
    let mut data = Vec::new();
    for cve in list.split(',').filter(|c| !c.is_empty()) {
        let score: Option<f64> = statement
            .query_row([cve], |r| r.get(0))
            .optional()
            .map_err(|e| format!("cannot read the local EPSS scores: {e}"))?;
        if let Some(score) = score {
            data.push(json!({"cve":cve,"epss":score}));
        }
    }
    Ok(json!({
        "source_url": format!("offline-db:{}", meta["source_url"].as_str().unwrap_or(SOURCE)),
        "fetched_at": meta["fetched_at"],
        "data": {"data": data},
    }))
}

#[cfg(test)]
mod tests {
    use super::{parse, unpack};
    use std::io::Write;

    #[test]
    fn an_unpacked_file_over_the_bound_is_refused() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(b"0123456789").unwrap();
        let gz = gz.finish().unwrap();
        assert_eq!(unpack(&gz, 10).unwrap(), "0123456789");
        assert_eq!(
            unpack(&gz, 9).unwrap_err(),
            "the EPSS file is over its size bound"
        );
        assert!(unpack(b"not gzip", 10)
            .unwrap_err()
            .starts_with("the EPSS file is not readable gzip text"));
    }

    #[test]
    fn a_file_is_read_whole_or_not_at_all() {
        let head =
            "#model_version:v2026.06.15,score_date:2026-11-27T12:00:25Z\ncve,epss,percentile\n";
        let text = format!("{head}CVE-1999-0001,0.04753,0.92661\nCVE-2026-12345,1,1\n");
        let (date, model, rows) = parse(&text).unwrap();
        assert_eq!(
            (date.as_str(), model.as_str()),
            ("2026-11-27T12:00:25Z", "v2026.06.15")
        );
        assert_eq!(rows, [("CVE-1999-0001", 0.04753), ("CVE-2026-12345", 1.0)]);
        for bad in [
            "CVE-1999-0001,1.5,0.9",
            "CVE-1999-0001,-0.1,0.9",
            "CVE-1999-0001,NaN,0.9",
            "CVE-1999-0001,0.1",
            "CVE-1999-0001,0.1,0.9,extra",
            "GHSA-xxxx,0.1,0.9",
            "CVE-1999-01,0.1,0.9",
            "",
        ] {
            let err = parse(&format!("{head}CVE-1999-0002,0.1,0.5\n{bad}\n")).unwrap_err();
            assert_eq!(err, "the EPSS file has an unreadable row 4", "{bad:?}");
        }
        assert!(parse("cve,epss,percentile\nCVE-1999-0001,0.1,0.9\n").is_err());
        assert!(parse(&head.replace("cve,epss,percentile", "cve,score")).is_err());
        assert!(parse("#score_date:2026-11-27\ncve,epss,percentile\n").is_err());
        let long = "9".repeat(65);
        for first in [
            "#model_version:,score_date:2026-11-27".to_owned(),
            format!("#model_version:v1,score_date:{long}"),
        ] {
            let err = parse(&format!("{first}\ncve,epss,percentile\n")).unwrap_err();
            assert_eq!(
                err,
                "the EPSS file has no model version and score date line"
            );
        }
    }

    #[test]
    fn saved_scores_that_are_not_a_regular_file_are_refused() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("epss.sqlite")).unwrap();
        assert_eq!(
            super::open(root.path(), 72.0).unwrap_err(),
            "the local EPSS scores are not a regular file"
        );
    }
}
