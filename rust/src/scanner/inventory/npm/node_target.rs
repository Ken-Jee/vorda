//! Node versions declared for the npm project directory.

use super::range::{comparator_sets, Interval};
use super::{exists, input, Path, Value};

const UNKNOWN: &str = "the project does not declare a Node version";
const UNSUPPORTED: &str = "a project Node version is dynamic, unsupported or unreadable";
const CONFLICT: &str = "the project declares conflicting Node versions";
const MAX_SPEC: usize = 256;
const MAX_CLAUSES: usize = 16;

pub(super) type Target = Result<Option<Regions>, &'static str>;

const MAX_REGIONS: usize = 64;
pub(super) const REGION_LIMIT: &str = "the npm Node range partition limit was reached";

#[derive(Clone, Default)]
pub(in crate::scanner) struct Regions(Vec<Interval>);

impl Regions {
    pub(super) fn project(target: &Target) -> Result<(Self, &'static str), &'static str> {
        match target {
            Ok(Some(ranges)) => Ok((
                ranges.clone(),
                "the project Node range spans compatible and incompatible versions",
            )),
            Ok(None) => Ok((Self(vec![Interval::ANY]), UNKNOWN)),
            Err(reason) => Err(reason),
        }
    }

    pub(in crate::scanner) fn empty(&self) -> bool {
        self.0.is_empty()
    }

    fn from_intervals(intervals: Vec<Interval>) -> Result<Self, &'static str> {
        let union = Interval::coalesce(intervals);
        if union.len() > MAX_REGIONS {
            return Err(REGION_LIMIT);
        }
        Ok(Self(union))
    }

    fn intersect(&self, other: &Self) -> Result<Self, &'static str> {
        Self::from_intervals(
            self.0
                .iter()
                .flat_map(|left| other.0.iter().filter_map(|right| left.intersect(right)))
                .collect(),
        )
    }

    pub(super) fn split(&self, engine: &Value) -> Result<(Self, Self), &'static str> {
        let required =
            engine_ranges(engine).ok_or("the registry declares an unsupported Node engine")?;
        let compatible = self.intersect(&required)?;
        let incompatible = self.without(&compatible)?;
        Ok((compatible, incompatible))
    }

    pub(in crate::scanner) fn without(&self, other: &Self) -> Result<Self, &'static str> {
        let mut left = self.0.clone();
        for right in &other.0 {
            left = left
                .iter()
                .flat_map(|clause| clause.subtract(right))
                .collect();
        }
        Self::from_intervals(left)
    }

    pub(in crate::scanner) fn extend(&mut self, other: &Self) -> Result<(), &'static str> {
        *self = Self::from_intervals(self.0.iter().chain(&other.0).cloned().collect())?;
        Ok(())
    }

    pub(in crate::scanner) fn parse(value: &Value) -> Option<Self> {
        let clauses = value.as_array()?;
        if clauses.is_empty() || clauses.len() > MAX_REGIONS {
            return None;
        }
        let mut intervals = Vec::new();
        for clause in clauses {
            let text = clause.as_str()?;
            if text.contains("||") || text.len() > MAX_SPEC {
                return None;
            }
            intervals.extend(ranges(text)?.0);
        }
        Self::from_intervals(intervals).ok()
    }

    pub(super) fn json(&self) -> Value {
        serde_json::json!(self.0.iter().map(ToString::to_string).collect::<Vec<_>>())
    }
}

fn engine_ranges(engine: &Value) -> Option<Regions> {
    // npm skips falsy engines.node. A truthy non-string fails checkEngine.
    match engine {
        Value::Null | Value::Bool(false) => Some(Regions(vec![Interval::ANY])),
        Value::Number(number) if number.as_f64() == Some(0.0) => Some(Regions(vec![Interval::ANY])),
        Value::String(spec) => ranges(spec),
        _ => Some(Regions::default()),
    }
}

fn ranges(spec: &str) -> Option<Regions> {
    if spec.len() > MAX_SPEC || spec.split("||").count() > MAX_CLAUSES {
        return None;
    }
    Regions::from_intervals(
        comparator_sets(spec)?
            .iter()
            .filter_map(|clause| clause.interval.stable())
            .collect(),
    )
    .ok()
}

#[derive(Default)]
struct Sources(Option<Regions>);

impl Sources {
    fn add(&mut self, version: &str) -> Result<(), &'static str> {
        // Project targets use stable versions. Do not treat an explicit prerelease
        // range as stable by dropping its suffix.
        let version = version.trim();
        if version.is_empty()
            || version.contains('+')
            || version
                .split_whitespace()
                .any(|word| word != "-" && word.contains('-'))
        {
            return Err(UNSUPPORTED);
        }
        let next = ranges(version).ok_or(UNSUPPORTED)?;
        let narrowed = match self.0.take() {
            None => next,
            Some(old) => old.intersect(&next).map_err(|_| UNSUPPORTED)?,
        };
        if narrowed.empty() {
            return Err(CONFLICT);
        }
        self.0 = Some(narrowed);
        Ok(())
    }
}

fn file_spec(path: &Path, root: &Path) -> Result<String, &'static str> {
    let bytes = input::read_regular(path, Some(root), 4096, false).map_err(|_| UNSUPPORTED)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| UNSUPPORTED)?;
    let mut lines = text
        .lines()
        .map(|line| {
            if path.file_name().is_some_and(|name| name == ".nvmrc") {
                line.split('#').next().unwrap_or("").trim()
            } else {
                line.trim()
            }
        })
        .filter(|line| !line.is_empty());
    let version = lines.next().ok_or(UNSUPPORTED)?;
    if lines.next().is_some() {
        return Err(UNSUPPORTED);
    }
    Ok(version.to_owned())
}

fn declared(manifest: &Value) -> Result<Option<&str>, &'static str> {
    match manifest.get("engines") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(engines)) => engines
            .get("node")
            .map(|node| node.as_str().ok_or(UNSUPPORTED))
            .transpose(),
        _ => Err(UNSUPPORTED),
    }
}

pub(super) fn project(manifest: &Value, dir: &Path, root: &Path) -> Target {
    let mut sources = Sources::default();
    if let Some(version) = declared(manifest)? {
        sources.add(version)?;
    }
    let root = dir
        .ancestors()
        .find(|ancestor| exists(&ancestor.join(".git")))
        .unwrap_or(root);
    for ancestor in dir.ancestors().take_while(|dir| dir.starts_with(root)) {
        let files = [".nvmrc", ".node-version"].map(|file| ancestor.join(file));
        let mut found = false;
        for path in files.iter().filter(|path| exists(path)) {
            sources.add(&file_spec(path, root)?)?;
            found = true;
        }
        if found {
            break;
        }
    }
    Ok(sources.0)
}

pub(in crate::scanner) fn filter_findings(
    findings: &mut Vec<Value>,
    covered: &mut std::collections::BTreeSet<String>,
    unchecked: &mut std::collections::BTreeMap<(String, String), Vec<String>>,
) {
    use crate::scanner::{array, string};
    use std::collections::{BTreeMap, BTreeSet};

    let package_key = |finding: &Value| {
        let package = &finding["package"];
        (
            string(package, "path").to_owned(),
            string(package, "name").to_owned(),
        )
    };
    let ids = |finding: &Value| {
        array(&finding["aliases"])
            .iter()
            .filter_map(Value::as_str)
            .chain(finding["advisory"].as_str())
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
    };
    let conditional: BTreeSet<_> = findings
        .iter()
        .filter(|f| f["package"].get("npm_node_targets").is_some())
        .map(package_key)
        .collect();
    if conditional.is_empty() {
        return;
    }
    let mut by_package = BTreeMap::<_, Vec<_>>::new();
    for (index, finding) in findings.iter().enumerate() {
        if finding["package"]["dependency_source"] == "npm-resolved-ranges" {
            let key = package_key(finding);
            if conditional.contains(&key) {
                by_package
                    .entry(key)
                    .or_default()
                    .push((ids(finding), vec![index]));
            }
        }
    }
    let mut drop = BTreeSet::new();
    for ((path, name), rows) in by_package {
        let mut groups: Vec<(BTreeSet<String>, Vec<usize>)> = Vec::new();
        for (mut aliases, mut indices) in rows {
            groups.retain_mut(|(other, members)| {
                if other.is_disjoint(&aliases) {
                    return true;
                }
                aliases.append(other);
                indices.append(members);
                false
            });
            groups.push((aliases, indices));
        }
        for (_, indices) in groups {
            let candidates = indices.iter().filter_map(|&index| {
                findings[index]["package"]
                    .get("npm_node_targets")
                    .map(|_| index)
            });
            if candidates.clone().count() < indices.len() {
                // A single version already proves this advisory on every target.
                for index in candidates {
                    covered.remove(string(&findings[index], "asset"));
                    drop.insert(index);
                }
                continue;
            }
            let first = &findings[indices[0]];
            let applies_everywhere = (|| {
                let possible = Regions::parse(&first["package"]["npm_node_project"])?;
                let mut affected = Regions::default();
                for &index in &indices {
                    let targets = Regions::parse(&findings[index]["package"]["npm_node_targets"])?;
                    affected.extend(&targets).ok()?;
                }
                Some(possible.without(&affected).ok()?.empty())
            })() == Some(true);
            if applies_everywhere {
                for index in indices {
                    let finding = &mut findings[index];
                    let package = &finding["package"];
                    let targets = array(&package["npm_node_targets"])
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" || ");
                    finding["title"] = serde_json::json!(format!(
                        "{name} {} on Node {targets}: {}",
                        string(package, "version"),
                        string(finding, "advisory")
                    ));
                }
            } else {
                let reason = string(&first["package"], "npm_node_reason");
                let advisory = string(first, "advisory");
                unchecked.entry((
                    "coverage:npm-node".into(),
                    format!("{advisory} does not have an affected dependency confirmed on every possible Node target because {reason}; scan a supported lockfile to check the installed version"),
                )).or_default().push(format!("{name} ({path})"));
                for index in indices {
                    covered.remove(string(&findings[index], "asset"));
                    drop.insert(index);
                }
            }
        }
    }
    let mut index = 0;
    findings.retain(|_| {
        let keep = !drop.contains(&index);
        index += 1;
        keep
    });
}
