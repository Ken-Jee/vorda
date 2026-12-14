//! Coverage is independent of whether a scan found vulnerabilities and of exit policy.
use super::array;
use crate::domain::Package;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Outcome {
    Checked,
    Unsupported,
    Failed,
}

#[derive(Default, Serialize)]
struct Counts {
    found: usize,
    assessed: usize,
    not_assessed: usize,
    #[serde(skip_serializing_if = "is_zero")]
    failed: usize,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

impl Counts {
    fn add(&mut self, outcome: Outcome) {
        self.found += 1;
        match outcome {
            Outcome::Checked => self.assessed += 1,
            Outcome::Unsupported => self.not_assessed += 1,
            Outcome::Failed => self.failed += 1,
        }
    }
}

/// Outcomes follow the input order, including every occurrence of a shared query.
pub(super) fn record(result: &mut Value, packages: &[Package], outcomes: &[Outcome]) {
    let mut ecosystems = BTreeMap::<&str, Counts>::new();
    let mut counts = Counts::default();
    for (p, &outcome) in packages.iter().zip(outcomes) {
        ecosystems.entry(&p.ecosystem).or_default().add(outcome);
        counts.add(outcome);
    }
    result["ecosystems"] = json!(ecosystems);
    result["coverage_evidence"] = json!({"counts":counts,"package_outcomes":outcomes});
}

pub(crate) fn finish(
    result: &mut Value,
    observations: Vec<Value>,
    discovered: bool,
    offline: bool,
    retained: bool,
) {
    let skipped = skipped_files(&observations);
    let counts = &result["coverage_evidence"]["counts"];
    let reason = if skipped > 0 {
        Some("skipped-files")
    } else if offline {
        Some("offline")
    } else if !array(&result["errors"]).is_empty() || counts["failed"].as_u64().unwrap_or(0) > 0 {
        Some("scan-errors")
    } else if !array(&result["not_assessed"]).is_empty() || counts["not_assessed"] != 0 {
        Some("not-assessed")
    } else if !discovered {
        Some("incomplete-discovery")
    } else if retained {
        Some("unverified-paths")
    } else {
        None
    };
    let evidence = &mut result["coverage_evidence"];
    evidence["status"] = json!(if reason.is_none() {
        "complete"
    } else {
        "partial"
    });
    evidence["reason"] = json!(reason);
    evidence["skipped_files"] = json!(skipped);
    evidence["observations"] = Value::Array(observations);
}

fn skipped_files(observations: &[Value]) -> usize {
    observations
        .iter()
        .filter(|o| o["kind"] == "not-covered-test-data")
        .count()
}

/// History keeps only the verdict. Detailed paths and outcomes stay in the checkpoint.
pub(crate) fn compact(evidence: &Value) -> Value {
    let skipped = evidence["skipped_files"]
        .as_u64()
        .unwrap_or_else(|| skipped_files(array(&evidence["observations"])) as u64);
    // Old checkpoints could claim completeness after a removal despite skipped inputs.
    let status = if skipped == 0 && evidence["status"] == "complete" {
        "complete"
    } else {
        "partial"
    };
    json!({"status":status,"reason":evidence["reason"],"skipped_files":skipped,"counts":evidence["counts"]})
}
