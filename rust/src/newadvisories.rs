//! `vorda check --new-advisories`: raise an advisory OSV just published without a rescan.
//!
//! A delta (`vorda db update --delta`) brings the offline database up to OSV's latest
//! changes. Only the packages those changes name, before or after the change, are looked
//! up in the inventory the last full check of the same scope saved, and each is checked
//! again exactly as a scan checks it. A hit is a finding in the mailbox like any other,
//! dated by the inventory it came from. With no saved inventory, or one older than the
//! limit, the result is unknown and the mailbox says so: packages added since could be
//! affected. Only public advisory data is downloaded; the inventory never leaves the store.
//!
//! The changes a delta applies are matched by the run that applied them. If `vorda db
//! update --delta` runs on its own, or this run stops between the delta and the mailbox,
//! those changes reach the mailbox with the next full check instead.
use crate::domain::{Package, Record, ScanOptions};
use crate::scanner::{self, array, feeds, osvdb, versions};
use crate::store::{identity, now, Store};
use crate::{Error, Result};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::Instant,
};

/// Two runs of the hourly watch check.
const MAX_AGE_HOURS: f64 = 2.0;

/// `vorda check --new-advisories`: the exit code is 3 with findings, 2 when unknown.
pub(crate) fn command(
    options: &ScanOptions,
    state: &Path,
    new_advisories: bool,
    from: Option<&Path>,
    as_json: bool,
    terminal: Option<&crate::cli::Terminal>,
) -> Result<i32> {
    if !new_advisories {
        return Err(Error::usage("--from requires --new-advisories"));
    }
    for (given, flag) in [
        (!options.inventory.exclude.is_empty(), "--exclude"),
        (options.inventory_file.is_some(), "--inventory-file"),
        (options.inventory.oci.is_some(), "--oci"),
        (options.offline, "--offline"),
        (options.offline_db == Some(false), "--online"),
    ] {
        if given {
            return Err(Error::usage(format!(
                "--new-advisories cannot be combined with {flag}"
            )));
        }
    }
    // Findings an online check made would be re-judged by the offline database.
    if options.offline_db.is_none() && !osvdb::configured_scan(state)? {
        return Err(Error::usage(ONLINE_MODE));
    }
    let mut store = Store::open(state)?;
    let result = Value::Object(check(options, &mut store, from)?);
    if as_json {
        crate::cli::emit(&crate::cli::json_output(&result)?)?;
    } else {
        crate::cli::emit(&summary(&result, terminal))?;
    }
    Ok(if !array(&result["findings"]).is_empty() {
        3
    } else if result["status"] == "unknown" {
        2
    } else {
        0
    })
}

const NO_INVENTORY: &str = "no full check has saved an inventory for these options yet, so new advisories cannot be matched; run `vorda check` with the same options";
const TOO_OLD: &str = "the saved inventory is older than the age limit, so packages added since then are not checked; run `vorda check` with the same options to refresh it";
const HEALTH_TITLE: &str = "New advisories not checked";
const ONLINE_MODE: &str = "--new-advisories uses the offline advisory database, but online mode is configured (VORDA_ADVISORIES or config.json). Pass --offline-db to override only when full checks for the same scope also use --offline-db; otherwise findings from an online full check are re-judged by the offline database.";

const SCAN_RUNNING: &str = "a full check is running; the next scheduled run will fetch the changes";
const NOT_UPDATED: &str = "a full check added this ecosystem while the update ran, so its changes were not fetched; the next run will check it";
const NOT_REREAD: &str = "the last full check could not read these paths again, so their packages were not checked; run a full check once they are readable";

/// Whether a check holds the scan lock, asked without waiting for it.
fn scan_running(store: &Store) -> Result<bool> {
    let path = store.root.join("scan.lock");
    if !path.exists() {
        return Ok(false);
    }
    // Closing the file releases a lock this probe took.
    let file = std::fs::File::open(path)?;
    Ok(fs2::FileExt::try_lock_exclusive(&file).is_err())
}

/// A scheduled run that left the database and the mailbox as they were: exit 0.
fn skipped(scope: &str, roots: &[String], why: &str) -> Record {
    let result = json!({"status":"skipped","scan_scope":scope,"scan_roots":roots,"reason":why,"findings":[],"errors":[]});
    result.as_object().unwrap().clone()
}

/// How old a saved inventory may be for a no-hit result to count (`VORDA_INVENTORY_MAX_AGE_HOURS`).
fn max_age_hours() -> f64 {
    std::env::var("VORDA_INVENTORY_MAX_AGE_HOURS")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(MAX_AGE_HOURS)
}

/// What the last full check of a scope saved: when it observed it, and its packages in the
/// ecosystems a delta covers and, by ecosystem, the count of the others.
struct Inventory {
    observed: Option<f64>,
    packages: Vec<Package>,
    not_covered: BTreeMap<String, usize>,
    /// Paths that still exist, of packages an earlier check saved, that the last one did not
    /// read again.
    not_reread: BTreeSet<String>,
}

fn saved(store: &Store, scope: &str) -> Result<Inventory> {
    let mut inventory = Inventory {
        observed: None,
        packages: Vec::new(),
        not_covered: BTreeMap::new(),
        not_reread: BTreeSet::new(),
    };
    let tables: i64 = store.db.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('asset_scopes','asset_observations')",
        [],
        |r| r.get(0),
    )?;
    if tables < 2 {
        return Ok(inventory);
    }
    inventory.observed = store
        .db
        .query_row(
            "SELECT observed FROM asset_scopes WHERE scope=?",
            [scope],
            |r| r.get(0),
        )
        .optional()?;
    // A check that is not complete keeps the rows earlier checks saved, with their own older
    // times: a package since upgraded or removed. Only the rows the last check saved are
    // matched; the paths of the others are reported as not checked.
    let rows = store
        .db
        .prepare("SELECT payload, observed >= (SELECT observed FROM asset_scopes WHERE scope=?) FROM asset_observations WHERE scope=?")?
        .query_map(params![scope, scope], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<bool>>(1)?))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    // An older row for a path the last check read again is an earlier version of it.
    let mut read = BTreeSet::new();
    for (row, current) in rows {
        let row: Value = serde_json::from_str(&row)?;
        // Configured tools without a package record are not matched against advisories.
        let Ok(package) = serde_json::from_value::<Package>(row["record"].clone()) else {
            continue;
        };
        if current != Some(true) {
            if versions::ECOSYSTEMS.contains(&package.ecosystem.as_str()) {
                inventory.not_reread.insert(package.path.clone());
            }
            continue;
        }
        read.insert(package.path.clone());
        if versions::ECOSYSTEMS.contains(&package.ecosystem.as_str()) {
            inventory.packages.push(package);
        } else {
            *inventory
                .not_covered
                .entry(package.ecosystem.clone())
                .or_default() += 1;
        }
    }
    // A check that is never complete keeps the rows of a deleted or moved lockfile for good;
    // its packages are gone with it. A path that cannot be checked counts as still there.
    inventory
        .not_reread
        .retain(|path| !read.contains(path) && Path::new(path).try_exists().unwrap_or(true));
    Ok(inventory)
}

pub fn check(options: &ScanOptions, store: &mut Store, from: Option<&Path>) -> Result<Record> {
    let start = Instant::now();
    let (roots, parts) = crate::cli::scope_parts(options, &options.inventory.roots)?;
    let scope = identity(&json!(parts))?;
    let scheduled = options.inventory.scheduled;
    // A running full check matches every advisory itself; this run waits for the next turn
    // with the delta not yet applied, so no change goes unmatched.
    if scheduled && scan_running(store)? {
        return Ok(skipped(&scope, &roots, SCAN_RUNNING));
    }
    // Read again under the scan lock below; here it only picks the ecosystems to update.
    let ecosystems: BTreeSet<String> = saved(store, &scope)?
        .packages
        .iter()
        .map(|p| p.ecosystem.clone())
        .collect();
    let mut errors = Vec::new();
    let (updates, touched) = if ecosystems.is_empty() {
        (Vec::new(), BTreeMap::new())
    } else {
        match osvdb::update_delta(&ecosystems.iter().cloned().collect::<Vec<_>>(), from) {
            Ok(done) => done,
            // The daily refresh holds the database; its full check matches what it brings.
            Err(e) if scheduled && e.to_string().contains(osvdb::BUSY) => {
                return Ok(skipped(&scope, &roots, osvdb::BUSY));
            }
            Err(e) => {
                errors.push(json!({"source":"advisory-update","error":e.to_string()}));
                (Vec::new(), BTreeMap::new())
            }
        }
    };
    let mut changes = 0;
    for line in &updates {
        let ecosystem = line["ecosystem"].as_str().unwrap_or("");
        // The KEV list is read by the check itself, which reports a list it cannot use.
        if ecosystem == "KEV" {
            continue;
        }
        changes += line["changed"].as_u64().unwrap_or(0) + line["removed"].as_u64().unwrap_or(0);
        if !["applied", "unchanged"].contains(&line["outcome"].as_str().unwrap_or("")) {
            errors.push(
                json!({"source":format!("advisory-update:{ecosystem}"),"error":line["error"]}),
            );
        }
    }
    let delivery = crate::delivery::Options {
        webhook: options.webhook.clone(),
        ntfy: options.ntfy.clone(),
        desktop: options.desktop,
    };
    let current = crate::delivery::channel_keys(&delivery)?;
    let lock = store.locked()?;
    // A full check that committed during the delta has the newer inventory.
    let Inventory {
        observed,
        packages,
        not_covered,
        not_reread,
    } = saved(store, &scope)?;
    // A full check that committed during the delta can add an ecosystem it did not update.
    for ecosystem in packages
        .iter()
        .map(|p| &p.ecosystem)
        .collect::<BTreeSet<_>>()
    {
        if !ecosystems.contains(ecosystem) {
            errors
                .push(json!({"source":format!("advisory-update:{ecosystem}"),"error":NOT_UPDATED}));
        }
    }
    if !not_reread.is_empty() {
        errors.push(json!({"source":"inventory","error":NOT_REREAD,"paths":not_reread}));
    }
    let affected: Vec<Package> = packages
        .iter()
        .filter(|p| {
            touched.get(&p.ecosystem).is_some_and(|names| {
                names.contains(&scanner::osvdb::index_name(
                    &p.ecosystem,
                    scanner::source_name(p),
                ))
            })
        })
        .cloned()
        .collect();
    let checked_at = now();
    let (mut findings, mut covered) = (Vec::new(), BTreeSet::new());
    if !affected.is_empty() {
        let scan = Value::Object(feeds::scan(
            &affected,
            &mut osvdb::LocalDb::new(&osvdb::root()),
        )?);
        errors.extend(array(&scan["errors"]).iter().cloned());
        covered.extend(
            array(&scan["covered"])
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned),
        );
        for mut finding in array(&scan["findings"]).iter().cloned() {
            finding["scan_scope"] = json!(scope);
            finding["inventory_observed_at"] = json!(observed);
            finding["advisories_checked_at"] = json!(checked_at);
            findings.push(finding);
        }
    }
    let age = observed.map(|at| ((checked_at - at) / 3600.0).max(0.0));
    let limit = max_age_hours();
    let stale = match age {
        None => Some(NO_INVENTORY),
        Some(age) if age > limit => Some(TOO_OLD),
        _ => None,
    };
    // Its own health finding: a full check of the scope closes it, as does a run that
    // finds the inventory fresh again.
    let key = format!("health:{scope}:new-advisories");
    let mut records = findings.clone();
    match stale {
        Some(why) => {
            errors.push(json!({"source":"inventory","error":why}));
            // Right after `vorda watch install`, the first full check is still to come.
            if !(scheduled && observed.is_none()) {
                records.push(json!({"key":key,"asset":key,"scan_scope":scope,"kind":"health","title":HEALTH_TITLE,"error":why}));
            }
        }
        None => {
            covered.insert(key);
        }
    }
    let records = records
        .into_iter()
        .map(|v| {
            v.as_object()
                .cloned()
                .ok_or_else(|| Error::new("invalid finding"))
        })
        .collect::<Result<Vec<_>>>()?;
    if let Err(error) = crate::delivery::expire(store, &current) {
        eprintln!("Warning: delivery housekeeping skipped: {error}");
    }
    let changed = store.reconcile_resolved(&records, &covered, &BTreeSet::new(), &current)?;
    drop(lock);
    let status = if !findings.is_empty() {
        "vulnerable"
    } else if !errors.is_empty() {
        "unknown"
    } else {
        "no-new-findings"
    };
    let mut result = json!({
        "status":status,
        "scan_scope":scope,
        "scan_roots":roots,
        "inventory_observed_at":observed,
        "inventory_age_hours":age.map(|a| (a * 100.0).round() / 100.0),
        "inventory_max_age_hours":limit,
        "inventory_packages":packages.len(),
        "not_covered":not_covered,
        "advisory_changes":changes,
        "advisory_updates":updates,
        "packages":affected,
        "findings":findings,
        "errors":errors,
        "new_messages":changed.len(),
        "advisories_checked_at":checked_at,
        "seconds":(start.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
    });
    if !current.is_empty() {
        result["delivery_errors"] = crate::delivery::drain(store, &delivery)?;
        if result["status"] != "vulnerable"
            && result["delivery_errors"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
        {
            result["status"] = json!("unknown");
        }
    }
    Ok(result.as_object().unwrap().clone())
}

/// The summary `check --new-advisories` prints without `--json`; `terminal` as for a scan.
pub(crate) fn summary(result: &Value, terminal: Option<&crate::cli::Terminal>) -> String {
    if result["status"] == "skipped" {
        return format!(
            "New advisories skipped: {}.\n",
            result["reason"].as_str().unwrap_or("?")
        );
    }
    let age = result["inventory_age_hours"].as_f64().map(osvdb::duration);
    let changes = result["advisory_changes"].as_u64().unwrap_or(0);
    let mut text = match &age {
        None => "New advisories: unknown. No saved inventory to match them against.\n".to_owned(),
        Some(age) => format!(
            "New advisories: {changes} changed in the offline database, matched against the inventory saved {age} ago ({} packages).\n",
            result["inventory_packages"]
        ),
    };
    if !array(&result["findings"]).is_empty() {
        text.push_str(&crate::cli::summary_for("check", result, terminal));
        return text;
    }
    if result["status"] == "no-new-findings" {
        text.push_str("No changed advisories affect a saved package.\n");
    }
    if let Some(covered) = result["not_covered"].as_object().filter(|m| !m.is_empty()) {
        let names: Vec<&str> = covered.keys().map(String::as_str).collect();
        text.push_str(&format!(
            "Not checked by --new-advisories: {} packages ({}); a full `vorda check` checks them.\n",
            covered.values().filter_map(Value::as_u64).sum::<u64>(),
            names.join(", ")
        ));
    }
    let mut errors = array(&result["errors"]).to_vec();
    errors.extend(array(&result["delivery_errors"]).iter().map(|e| {
        json!({"source": format!("delivery to {}", e["channel"].as_str().unwrap_or("?")), "error": e["error"]})
    }));
    if !errors.is_empty() {
        text.push_str(&format!("{} errors:\n", errors.len()));
        for e in errors {
            text.push_str(&format!(
                "  {}: {}\n",
                e["source"].as_str().unwrap_or("?"),
                e["error"].as_str().unwrap_or("?")
            ));
        }
    }
    text
}
