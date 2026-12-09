use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fmt;

use pep440_rs::{Version, VersionSpecifiers};
use pep508_rs::{
    ExtraName, MarkerEnvironment, MarkerEnvironmentBuilder, PackageName, Requirement, VersionOrUrl,
};
use pubgrub::{
    Dependencies, DependencyConstraints, DependencyProvider, PackageResolutionStatistics, Ranges,
};
use serde::Deserialize;

use super::{declaration, exact_pin, lock_validation, without_comment, Registry};

const MAX_STEPS: usize = 4096;

/// The interpreter a resolution targets: CPython on Linux x86-64.
pub(crate) struct Target {
    version: Version,
    environment: MarkerEnvironment,
    full: String,
    /// Where the version came from, such as `Dockerfile`, or `default`.
    pub(crate) source: String,
}

impl Target {
    pub(crate) const DEFAULT: (u64, u64, u64) = (3, 11, 0);

    pub(crate) fn new(major: u64, minor: u64, patch: u64, source: &str) -> Self {
        let full = format!("{major}.{minor}.{patch}");
        let short = format!("{major}.{minor}");
        let environment = MarkerEnvironmentBuilder {
            implementation_name: "cpython",
            implementation_version: &full,
            os_name: "posix",
            platform_machine: "x86_64",
            platform_python_implementation: "CPython",
            platform_release: "",
            platform_system: "Linux",
            platform_version: "",
            python_full_version: &full,
            python_version: &short,
            sys_platform: "linux",
        }
        .try_into()
        .expect("numeric CPython versions form a valid marker environment");
        Self {
            version: full.parse().expect("numeric CPython version"),
            environment,
            full,
            source: source.into(),
        }
    }

    pub(crate) fn default_target() -> Self {
        let (major, minor, patch) = Self::DEFAULT;
        Self::new(major, minor, patch, "default")
    }

    pub(crate) fn full(&self) -> &str {
        &self.full
    }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
enum Key {
    Root,
    Package(PackageName, Option<ExtraName>),
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Root => f.write_str("requirements input"),
            Self::Package(name, None) => name.fmt(f),
            Self::Package(name, Some(extra)) => write!(f, "{name}[{extra}]"),
        }
    }
}

type Range = Ranges<Version>;
type Constraints = DependencyConstraints<Key, Range>;

fn requirements(
    specs: impl IntoIterator<Item = impl AsRef<str>>,
    extras: &[ExtraName],
    target: &Target,
) -> Result<Constraints, String> {
    let mut constraints = Constraints::default();
    for spec in specs {
        let spec = spec.as_ref();
        if spec.starts_with('-') {
            return Err(format!(
                "pip options and includes need a lockfile ({})",
                lock_validation::display(spec)
            ));
        }
        if spec.len() > 4096 {
            return Err("a requirement exceeds the PyPI input length limit".into());
        }
        let req: Requirement = spec
            .parse()
            .map_err(|_| format!("unsupported requirement {}", lock_validation::display(spec)))?;
        if req.marker.contents().is_some_and(|marker| {
            let marker = marker.to_string();
            marker.contains("platform_release") || marker.contains("platform_version")
        }) {
            return Err("kernel-specific environment markers need a lockfile".into());
        }
        let applies = req.marker.evaluate(&target.environment, &[])
            || extras.iter().any(|extra| {
                req.marker
                    .evaluate(&target.environment, std::slice::from_ref(extra))
            });
        if !applies {
            continue;
        }
        let range = match req.version_or_url {
            Some(VersionOrUrl::Url(_)) => {
                return Err("direct package sources are unsupported".into())
            }
            Some(VersionOrUrl::VersionSpecifier(specifiers)) => {
                if specifiers
                    .iter()
                    .any(|specifier| specifier.operator() == &pep440_rs::Operator::ExactEqual)
                {
                    return Err("arbitrary version equality is unsupported".into());
                }
                if let Some((_, pin)) = exact_pin(declaration(spec)) {
                    Range::singleton(
                        pin.parse::<Version>()
                            .map_err(|_| "invalid exact version")?,
                    )
                } else if specifiers
                    .iter()
                    .any(|specifier| specifier.version().any_prerelease())
                {
                    return Err("ranges that explicitly request prereleases need a lockfile".into());
                } else {
                    specifiers.into()
                }
            }
            None => Range::full(),
        };
        let base = Key::Package(req.name.clone(), None);
        merge(&mut constraints, base, &range);
        for extra in req.extras {
            merge(
                &mut constraints,
                Key::Package(req.name.clone(), Some(extra)),
                &range,
            );
        }
        if constraints.len() > super::MAX_FETCHES {
            return Err("the PyPI dependency count limit was reached".into());
        }
    }
    Ok(constraints)
}

fn merge(constraints: &mut Constraints, key: Key, range: &Range) {
    constraints
        .entry(key)
        .and_modify(|existing| *existing = existing.intersection(range))
        .or_insert_with(|| range.clone());
}

fn valid_python(spec: Option<&str>, target: &Target) -> Result<bool, String> {
    let Some(spec) = spec.filter(|s| !s.trim().is_empty()) else {
        return Ok(true);
    };
    let versions: VersionSpecifiers = spec
        .parse()
        .map_err(|_| "invalid Requires-Python metadata")?;
    Ok(versions.contains(&target.version))
}

/// Non-yanked final releases, newest first, with each file's `requires_python`.
pub(super) type Releases = Vec<(Version, Vec<Option<String>>)>;

pub(super) fn releases(body: &[u8]) -> Result<Releases, String> {
    #[derive(Deserialize)]
    struct File {
        yanked: bool,
        requires_python: Option<String>,
    }
    #[derive(Deserialize)]
    struct Index {
        releases: BTreeMap<String, Vec<File>>,
    }
    let index: Index = serde_json::from_slice(body).map_err(|_| "invalid PyPI project metadata")?;
    let mut releases: Releases = index
        .releases
        .into_iter()
        .filter_map(|(version, files)| {
            let version = version.parse::<Version>().ok()?;
            let files: Vec<_> = files
                .into_iter()
                .filter(|f| !f.yanked)
                .map(|f| f.requires_python)
                .collect();
            (!version.any_prerelease() && !files.is_empty()).then_some((version, files))
        })
        .collect();
    releases.sort_unstable_by(|a, b| b.0.cmp(&a.0));
    releases.dedup_by(|a, b| a.0 == b.0);
    Ok(releases)
}

/// Versions with at least one file installable on `target`, newest first.
pub(super) fn candidates(releases: &Releases, target: &Target) -> Vec<Version> {
    releases
        .iter()
        .filter(|(_, files)| {
            files
                .iter()
                .any(|spec| valid_python(spec.as_deref(), target).unwrap_or(false))
        })
        .map(|(version, _)| version.clone())
        .collect()
}

struct Provider<'a> {
    registry: RefCell<&'a mut Registry>,
    roots: Constraints,
    steps: Cell<usize>,
    target: &'a Target,
}

impl DependencyProvider for Provider<'_> {
    type P = Key;
    type V = Version;
    type VS = Range;
    type Priority = bool;
    type M = String;
    type Err = std::io::Error;

    fn prioritize(&self, _: &Key, range: &Range, _: &PackageResolutionStatistics) -> bool {
        range.as_singleton().is_some()
    }

    fn choose_version(&self, key: &Key, range: &Range) -> Result<Option<Version>, Self::Err> {
        let Key::Package(name, _) = key else {
            let version = Version::new([0]);
            return Ok(range.contains(&version).then_some(version));
        };
        if let Some(version) = range.as_singleton() {
            return Ok(Some(version.clone()));
        }
        let mut registry = self.registry.borrow_mut();
        let releases = registry
            .releases(name.as_ref())
            .map_err(|err| std::io::Error::other(format!("{name}: {err}")))?;
        Ok(candidates(releases, self.target)
            .into_iter()
            .find(|version| range.contains(version)))
    }

    fn get_dependencies(
        &self,
        key: &Key,
        version: &Version,
    ) -> Result<Dependencies<Key, Range, String>, Self::Err> {
        let Key::Package(name, extra) = key else {
            return Ok(Dependencies::Available(self.roots.clone()));
        };
        let version_string = version.to_string();
        let error = |err| std::io::Error::other(format!("{name}@{version}: {err}"));
        lock_validation::entry(name.as_ref(), &version_string, "PyPI")
            .map_err(|_| error("invalid PyPI coordinates".into()))?;
        let release = self
            .registry
            .borrow_mut()
            .metadata(name.as_ref(), &version_string)
            .map_err(error)?;
        if !valid_python(release.requires_python.as_deref(), self.target).map_err(error)? {
            return Ok(Dependencies::Unavailable(format!(
                "requires a different Python version than {}",
                self.target.full
            )));
        }

        let mut constraints = requirements(
            release.requires_dist.unwrap_or_default(),
            extra.as_slice(),
            self.target,
        )
        .map_err(error)?;
        if extra.is_some() {
            merge(
                &mut constraints,
                Key::Package(name.clone(), None),
                &Range::singleton(version.clone()),
            );
        }
        Ok(Dependencies::Available(constraints))
    }

    fn should_cancel(&self) -> Result<(), Self::Err> {
        let steps = self.steps.get();
        self.steps.set(steps + 1);
        if steps >= MAX_STEPS {
            return Err(std::io::Error::other(
                "the PyPI resolution step limit was reached",
            ));
        }
        Ok(())
    }
}

pub(super) fn resolve(
    registry: &mut Registry,
    text: &str,
    target: &Target,
) -> Result<BTreeMap<String, String>, String> {
    let lines = text
        .trim_start_matches('\u{feff}')
        .lines()
        .map(|line| without_comment(line.trim()).trim())
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let roots = requirements(lines, &[], target)?;
    let provider = Provider {
        registry: RefCell::new(registry),
        roots,
        steps: Cell::new(0),
        target,
    };
    let selected =
        pubgrub::resolve(&provider, Key::Root, Version::new([0])).map_err(|error| match error {
            pubgrub::PubGrubError::NoSolution(_) => {
                format!(
                    "no compatible resolution for CPython {} on Linux x86-64",
                    target.full
                )
            }
            pubgrub::PubGrubError::ErrorRetrievingDependencies { source, .. }
            | pubgrub::PubGrubError::ErrorChoosingVersion { source, .. }
            | pubgrub::PubGrubError::ErrorInShouldCancel(source) => source.to_string(),
        })?;
    Ok(selected
        .into_iter()
        .filter_map(|(key, version)| match key {
            Key::Package(name, None) => Some((name.to_string(), version.to_string())),
            _ => None,
        })
        .collect())
}
