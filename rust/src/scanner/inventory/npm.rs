pub(in crate::scanner) mod node_target;
mod range;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use node_semver::Version;
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{value::RawValue, Value};

use self::node_target::{Regions, Target};
use self::range::comparator_sets;
use super::MAX_INPUT_PACKAGES;
use super::{error, input, lock_validation, over_input_cap, package, Package, Result};

const MAX_FETCHES: usize = 2048;
const MAX_BYTES: u64 = 384 * 1024 * 1024;
const MAX_RESPONSE: u64 = 32 * 1024 * 1024;
const MAX_TARBALL_WIRE: u64 = 4 * 1024 * 1024;
const MAX_TARBALL_DECODED: u64 = 16 * 1024 * 1024;
const BUDGET: Duration = Duration::from_secs(210);
const PER_REQUEST: Duration = Duration::from_secs(5);
const ESTIMATED: &str = "npm dependencies resolved from ranges, may differ from your install";
const TIME_LIMIT: &str = "the npm registry time limit was reached";
const SHRINKWRAPPED: &str = "the published npm-shrinkwrap.json can pin a different version";
const UNKNOWN_SHRINKWRAP: &str =
    "the registry metadata and bounded archive checks could not confirm whether this release has a shrinkwrap";
const WORKSPACE_LIMIT: &str =
    "npm workspace members could not be determined; scan with a supported lockfile";

fn check_time(deadline: Instant) -> std::result::Result<(), &'static str> {
    if Instant::now() >= deadline {
        return Err(TIME_LIMIT);
    }
    Ok(())
}

#[derive(Deserialize)]
struct Metadata {
    name: String,
    #[serde(default, rename = "dist-tags")]
    tags: HashMap<String, String>,
    versions: BTreeMap<String, Release>,
}

#[derive(Deserialize)]
struct Release {
    #[serde(default, rename = "_hasShrinkwrap")]
    shrinkwrap: Value,
    #[serde(default)]
    deprecated: Value,
    #[serde(default)]
    engines: Value,
    #[serde(default)]
    dependencies: Option<Box<RawValue>>,
    #[serde(default, rename = "optionalDependencies")]
    optional: Option<Box<RawValue>>,
    #[serde(default, rename = "peerDependencies")]
    peers: Option<Box<RawValue>>,
    #[serde(default, rename = "peerDependenciesMeta")]
    peer_meta: Option<Box<RawValue>>,
    #[serde(default, rename = "bundleDependencies")]
    bundle: Option<Box<RawValue>>,
    #[serde(default, rename = "bundledDependencies")]
    bundled: Option<Box<RawValue>>,
}

impl Release {
    fn deprecated(&self) -> bool {
        match &self.deprecated {
            Value::Null | Value::Bool(false) => false,
            Value::String(reason) => !reason.is_empty(),
            Value::Number(number) => number.as_f64() != Some(0.0),
            _ => true,
        }
    }

    fn edges(&self) -> Value {
        let decode = |field: Option<&RawValue>| {
            field.map_or(Value::Null, |raw| {
                serde_json::from_str(raw.get()).unwrap_or(Value::Bool(false))
            })
        };
        serde_json::json!({
            "dependencies": decode(self.dependencies.as_deref()),
            "optionalDependencies": decode(self.optional.as_deref()),
            "peerDependencies": decode(self.peers.as_deref()),
            "peerDependenciesMeta": decode(self.peer_meta.as_deref()),
            "bundleDependencies": decode(self.bundle.as_deref()),
            "bundledDependencies": decode(self.bundled.as_deref()),
        })
    }
}

type Pick<'a> = (&'a str, &'a Release, Regions);

impl Metadata {
    fn select(
        &self,
        spec: &str,
        deadline: Instant,
        possible: &Regions,
    ) -> std::result::Result<Vec<Pick<'_>>, &'static str> {
        const NO_MATCH: &str = "no version matched the npm dependency specifier";
        const MAX_PICKS: usize = 32;

        check_time(deadline)?;
        let exact = spec.trim_start_matches('=').trim();
        let exact = exact.strip_prefix('v').unwrap_or(exact);
        let pinned = if exact.parse::<Version>().is_ok() {
            Some(exact.split('+').next().unwrap_or(exact))
        } else {
            self.tags.get(spec).map(String::as_str)
        };
        if let Some(version) = pinned {
            version.parse::<Version>().map_err(|_| NO_MATCH)?;
            return self
                .versions
                .get_key_value(version)
                .map(|(v, r)| vec![(v.as_str(), r, possible.clone())])
                .ok_or(NO_MATCH);
        }

        let spec = if spec.is_empty() { "*" } else { spec };
        let sets = comparator_sets(spec).ok_or(NO_MATCH)?;
        let matches = |version: &Version| sets.iter().any(|set| set.satisfies(version));
        // npm-pick-manifest 9.1.0 (npm CLI 10.8.2), ordinary public installs:
        // https://github.com/npm/cli/blob/v10.8.2/node_modules/npm-pick-manifest/lib/index.js#L108-L175
        // Eligible latest wins where compatible. Apply compatibility in rank
        // order to the remaining Node targets, then use the fallback wherever
        // all matching releases are incompatible.
        let mut remaining = possible.clone();
        let mut picks = Vec::<Pick<'_>>::new();
        if let Some((version, release)) = self.tags.get("latest").and_then(|version| {
            self.versions.get_key_value(version).filter(|(v, release)| {
                !release.deprecated()
                    && v.parse::<Version>()
                        .is_ok_and(|v| spec == "*" || matches(&v))
            })
        }) {
            let (wins, rest) = remaining.split(&release.engines["node"])?;
            if !wins.empty() {
                picks.push((version, release, wins));
            }
            if rest.empty() {
                return Ok(picks);
            }
            remaining = rest;
        }

        let mut ranked = Vec::new();
        for (key, release) in &self.versions {
            check_time(deadline)?;
            if let Ok(version) = key.parse::<Version>() {
                if matches(&version) {
                    ranked.push(((!release.deprecated(), version, key.as_str()), release));
                }
            }
        }
        ranked.sort_unstable_by(|(a, _), (b, _)| b.cmp(a));
        let ((_, _, fallback), fallback_release) = ranked.first().ok_or(NO_MATCH)?;
        for ((_, _, version), release) in &ranked {
            check_time(deadline)?;
            let (wins, rest) = remaining.split(&release.engines["node"])?;
            if !wins.empty() {
                picks.push((version, release, wins));
                if picks.len() > MAX_PICKS {
                    return Err("the npm Node candidate release limit was reached");
                }
            }
            remaining = rest;
            if remaining.empty() {
                break;
            }
        }
        if !remaining.empty() {
            if let Some((_, _, regions)) = picks.iter_mut().find(|(v, _, _)| v == fallback) {
                regions.extend(&remaining)?;
            } else if picks.len() < MAX_PICKS {
                picks.push((fallback, fallback_release, remaining));
            } else {
                return Err("the npm Node candidate release limit was reached");
            }
        }
        Ok(picks)
    }
}

#[derive(Default)]
pub(super) struct Registry {
    deadline: Option<Instant>,
    client: Option<reqwest::blocking::Client>,
    bytes: u64,
    fetches: usize,
    cache: HashMap<String, std::result::Result<Metadata, &'static str>>,
    release_flags: HashMap<(String, String), Option<bool>>,
    projects: HashMap<(PathBuf, bool), Result<Option<Rc<Workspace>>>>,
    #[cfg(test)]
    lookups: usize,
}

impl Registry {
    fn metadata(
        &mut self,
        name: &str,
        deadline: Instant,
    ) -> std::result::Result<&Metadata, &'static str> {
        #[cfg(test)]
        {
            self.lookups += 1;
        }
        check_time(deadline)?;
        if !self.cache.contains_key(name) {
            self.check_registry_limits()?;
            let answer = self
                .download::<Metadata>(name, None, deadline)
                .and_then(|metadata| {
                    if metadata.name == name {
                        Ok(metadata)
                    } else {
                        Err("the npm registry returned a different package name")
                    }
                });
            self.cache.insert(name.into(), answer);
        }
        check_time(deadline)?;
        self.cache[name].as_ref().map_err(|&reason| reason)
    }

    fn shrinkwrap_flag(&mut self, name: &str, version: &str, deadline: Instant) -> Option<bool> {
        let key = (name.to_owned(), version.to_owned());
        if let Some(flag) = self.release_flags.get(&key) {
            return *flag;
        }
        self.check_registry_limits().ok()?;
        #[derive(Deserialize)]
        struct VersionDocument {
            name: String,
            version: String,
            #[serde(rename = "_hasShrinkwrap")]
            has_shrinkwrap: bool,
        }
        let flag = self
            .download::<VersionDocument>(name, Some(version), deadline)
            .ok()
            .filter(|doc| doc.name == name && doc.version == version && Instant::now() < deadline)
            .map(|doc| doc.has_shrinkwrap)
            .or_else(|| self.tarball_shrinkwrap(name, version, deadline));
        self.release_flags.insert(key, flag);
        flag
    }

    fn check_registry_limits(&self) -> std::result::Result<(), &'static str> {
        if self.fetches >= MAX_FETCHES {
            return Err("the npm registry request limit was reached");
        }
        if self.bytes >= MAX_BYTES {
            return Err("the npm registry scan byte limit was reached");
        }
        Ok(())
    }

    fn download<T: DeserializeOwned>(
        &mut self,
        name: &str,
        version: Option<&str>,
        deadline: Instant,
    ) -> std::result::Result<T, &'static str> {
        let name = name.replace('/', "%2f");
        let (path, accept) = match version {
            Some(version) => (format!("{name}/{version}"), "application/json"),
            None => (name, "application/vnd.npm.install-v1+json"),
        };
        let response = self.request(&path, accept, "gzip", deadline)?;
        let gzip = response
            .headers()
            .get("content-encoding")
            .is_some_and(|v| v == "gzip");
        let mut body = Vec::new();
        let limit = MAX_RESPONSE.min(MAX_BYTES - self.bytes);
        let wire = response.take(MAX_RESPONSE + 1);
        let read = if gzip {
            flate2::read::GzDecoder::new(wire)
                .take(limit + 1)
                .read_to_end(&mut body)
        } else {
            wire.take(limit + 1).read_to_end(&mut body)
        };
        self.bytes += body.len() as u64;
        read.map_err(|_| "could not read the npm registry response")?;
        if body.len() as u64 > limit {
            return Err(if limit < MAX_RESPONSE {
                "the npm registry scan byte limit was reached"
            } else {
                "the npm registry response exceeded the byte limit"
            });
        }
        serde_json::from_slice(&body).map_err(|_| "the npm registry returned invalid metadata")
    }

    fn tarball_shrinkwrap(&mut self, name: &str, version: &str, deadline: Instant) -> Option<bool> {
        let basename = name.rsplit('/').next()?;
        let path = format!("{name}/-/{basename}-{version}.tgz");
        let response = self
            .request(&path, "application/octet-stream", "identity", deadline)
            .ok()?;
        let mut compressed = Vec::new();
        let wire_limit = MAX_TARBALL_WIRE.min(MAX_BYTES - self.bytes);
        let read = response.take(wire_limit + 1).read_to_end(&mut compressed);
        if read.is_err() || compressed.len() as u64 > wire_limit {
            self.bytes += compressed.len() as u64;
            return None;
        }
        let limit = MAX_TARBALL_DECODED.min(MAX_BYTES - self.bytes);
        let mut archive = Vec::new();
        let read = flate2::read::MultiGzDecoder::new(compressed.as_slice())
            .take(limit + 1)
            .read_to_end(&mut archive);
        self.bytes += (compressed.len().max(archive.len())) as u64;
        read.ok()?;
        if archive.len() as u64 > limit || check_time(deadline).is_err() {
            return None;
        }
        archive_shrinkwrap(&archive)
    }

    fn request(
        &mut self,
        path: &str,
        accept: &str,
        encoding: &str,
        deadline: Instant,
    ) -> std::result::Result<reqwest::blocking::Response, &'static str> {
        check_time(deadline)?;
        self.check_registry_limits()?;
        if self.client.is_none() {
            self.client = Some(
                reqwest::blocking::Client::builder()
                    .min_tls_version(reqwest::tls::Version::TLS_1_2)
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .map_err(|_| "could not start the npm registry client")?,
            );
        }
        self.fetches += 1;
        let response = self
            .client
            .as_ref()
            .unwrap()
            .get(format!("https://registry.npmjs.org/{path}"))
            .header("Accept", accept)
            .header("Accept-Encoding", encoding)
            .header("User-Agent", "vorda")
            .timeout(
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(PER_REQUEST),
            )
            .send()
            .map_err(|_| "the npm registry request failed")?;
        if !response.status().is_success() {
            return Err("the public npm registry did not return the requested package data");
        }
        Ok(response)
    }

    pub(super) fn read(&mut self, path: &Path, root: &Path) -> Result<(Vec<Package>, Vec<String>)> {
        let manifest = read_manifest(path, root)?;
        let dir = path.parent().unwrap_or(root);
        let deadline = *self.deadline.get_or_insert_with(|| Instant::now() + BUDGET);
        let mut workspaces = Vec::new();
        let boundary = dir.ancestors().find(|p| exists(&p.join(".git")));
        for ancestor in dir
            .ancestors()
            .take_while(|p| boundary.is_none_or(|root| p.starts_with(root)))
        {
            let inside = ancestor.starts_with(root);
            for file in [
                ".npmrc",
                "npm-shrinkwrap.json",
                "pnpm-workspace.yaml",
                ".yarnrc",
                ".yarnrc.yml",
            ] {
                if exists(&ancestor.join(file)) {
                    return Err(error(format!("{file} may change dependency selection; scan with a supported lockfile to check this manifest")));
                }
            }
            let project = self.projects.entry((ancestor.to_path_buf(), inside)).or_insert_with(|| {
                if ancestor == dir {
                    return workspace(ancestor, &manifest, deadline);
                }
                let candidate = ancestor.join("package.json");
                if !exists(&candidate) {
                    return Ok(None);
                }
                let parent = read_manifest(&candidate, ancestor)?;
                if !inside && populated(&parent["workspaces"]) {
                    return Err(error("npm workspace root is outside the selected folder; include the workspace root or scan with a supported lockfile"));
                }
                if !inside {
                    return check_package_manager(&parent).map(|()| None);
                }
                workspace(ancestor, &parent, deadline)
            });
            match project {
                Ok(Some(ws)) if ancestor == dir || ws.members.contains(dir) => {
                    workspaces.push(Rc::clone(ws))
                }
                Ok(Some(_)) => return Err(error("package is outside the discovered npm workspace members; scan with a supported lockfile")),
                Ok(None) => {}
                Err(reason) => return Err(error(reason.to_string())),
            }
        }
        let overrides =
            populated(&manifest["overrides"]) || workspaces.iter().any(|ws| ws.overrides);
        let overridden = override_names(&manifest["overrides"])
            .chain(
                workspaces
                    .iter()
                    .flat_map(|ws| ws.overridden.iter().map(String::as_str)),
            )
            .collect();
        let target = workspaces.last().map_or_else(
            || node_target::project(&manifest, dir, root),
            |workspace| workspace.target.clone(),
        );
        resolve(
            &manifest,
            &path.to_string_lossy(),
            deadline,
            (overrides, &overridden),
            &workspaces,
            &target,
            |name, spec, possible| {
                // Detach the releases from the metadata cache before checking
                // archive flags, which can also update the registry.
                let picks: Vec<_> = self
                    .metadata(name, deadline)?
                    .select(spec, deadline, possible)?
                    .into_iter()
                    .map(|(version, release, regions)| {
                        (
                            version.to_owned(),
                            release.edges(),
                            release.shrinkwrap.clone(),
                            regions,
                        )
                    })
                    .collect();
                picks
                    .into_iter()
                    .map(|(version, edges, flag, regions)| {
                        if lock_validation::entry_issue(name, &version, "npm").is_some() {
                            return Err("the registry selected an invalid version");
                        }
                        check_time(deadline)?;
                        let shrinkwrap = match flag {
                            Value::Bool(true) => Some(SHRINKWRAPPED),
                            Value::Bool(false) => None,
                            Value::Null
                                if overrides
                                    || (!populated(&edges["dependencies"])
                                        && !populated(&edges["optionalDependencies"])) =>
                            {
                                None
                            }
                            Value::Null => match self.shrinkwrap_flag(name, &version, deadline) {
                                Some(true) => Some(SHRINKWRAPPED),
                                Some(false) => None,
                                None => Some(UNKNOWN_SHRINKWRAP),
                            },
                            _ => Some(UNKNOWN_SHRINKWRAP),
                        };
                        Ok(Selection {
                            version,
                            edges,
                            shrinkwrap,
                            regions,
                        })
                    })
                    .collect()
            },
        )
    }
}

fn exists(path: &Path) -> bool {
    !matches!(path.symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

fn archive_shrinkwrap(bytes: &[u8]) -> Option<bool> {
    // A missing marker is conclusive only after reading a complete archive.
    if !bytes.ends_with(&[0; 1024]) {
        return None;
    }
    let mut archive = tar::Archive::new(bytes);
    archive.set_ignore_zeros(true);
    let mut present = false;
    let mut has_entries = false;
    for entry in archive.entries().ok()? {
        let entry = entry.ok()?;
        let path = entry.path().ok()?;
        if path.components().any(|part| {
            matches!(
                part,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        }) {
            return None;
        }
        let mut parts = path.components().filter(|part| *part != Component::CurDir);
        let Component::Normal(root) = parts.next()? else {
            return None;
        };
        has_entries = true;
        match parts.next() {
            Some(Component::Normal(file)) if parts.next().is_none() => {
                present |= file.eq_ignore_ascii_case("npm-shrinkwrap.json");
            }
            None => present |= root.eq_ignore_ascii_case("npm-shrinkwrap.json"),
            _ => {}
        }
    }
    has_entries.then_some(present)
}

fn read_manifest(path: &Path, root: &Path) -> Result<Value> {
    let bytes = input::read_regular(path, Some(root), input::MAX_FILE, false)?;
    serde_json::from_slice::<Value>(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes))
        .ok()
        .filter(Value::is_object)
        .ok_or_else(|| error("invalid package.json; coverage is unknown"))
}

fn populated(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
        _ => true,
    }
}

struct Workspace {
    target: Target,
    members: HashSet<PathBuf>,
    names: HashSet<String>,
    overrides: bool,
    overridden: HashSet<String>,
}

fn override_names(overrides: &Value) -> impl Iterator<Item = &str> {
    overrides
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, value)| !value.is_object() || value.get(".").is_some())
        .map(|(key, _)| lock_validation::locator(key).map_or(key.as_str(), |(name, _)| name))
}

fn check_package_manager(manifest: &Value) -> Result<()> {
    if populated(&manifest["resolutions"])
        || manifest
            .get("packageManager")
            .is_some_and(|m| !m.as_str().is_some_and(|s| s.starts_with("npm@")))
    {
        return Err(error("npm range resolution requires npm package-manager context; scan with a supported lockfile"));
    }
    Ok(())
}

fn workspace(dir: &Path, manifest: &Value, deadline: Instant) -> Result<Option<Rc<Workspace>>> {
    check_package_manager(manifest)?;
    let config = &manifest["workspaces"];
    if !populated(config) {
        return Ok(None);
    }
    let patterns = config
        .get("packages")
        .unwrap_or(config)
        .as_array()
        .ok_or_else(|| error(WORKSPACE_LIMIT))?;
    // The shared matcher covers folder names, segment wildcards and a trailing globstar.
    // Require a lock for other npm glob syntax so an undiscovered member can't leak to npm.
    if patterns.iter().any(|pattern| {
        let Some(pattern) = pattern.as_str() else {
            return true;
        };
        let pattern = pattern.trim_start_matches("./").trim_end_matches('/');
        let prefix = pattern.strip_suffix("/**").unwrap_or(pattern);
        !lock_validation::inside_project(pattern)
            || pattern.contains(['!', '?', '[', ']', '{', '}', '(', ')', '\\'])
            || pattern
                .split('/')
                .any(|s| s.is_empty() || s == "." || s == ".git")
            || (pattern != "**" && prefix.split('/').any(|s| s.matches('*').count() > 1))
    }) {
        return Err(error(WORKSPACE_LIMIT));
    }
    let patterns = lock_validation::Workspaces::new(Some(manifest)).map_err(error)?;
    let mut workspace = Workspace {
        target: node_target::project(manifest, dir, dir),
        members: HashSet::new(),
        names: HashSet::new(),
        overrides: populated(&manifest["overrides"]),
        overridden: override_names(&manifest["overrides"])
            .map(str::to_owned)
            .collect(),
    };
    let mut pending = vec![dir.to_owned()];
    let mut visited = 0;
    while let Some(folder) = pending.pop() {
        check_time(deadline).map_err(error)?;
        for entry in fs::read_dir(&folder).map_err(error)? {
            visited += 1;
            if visited > 100_000 {
                return Err(error(WORKSPACE_LIMIT));
            }
            check_time(deadline).map_err(error)?;
            let entry = entry.map_err(error)?;
            let ty = entry.file_type().map_err(error)?;
            if entry.file_name() == "node_modules" || entry.file_name() == ".git" {
                continue;
            }
            let path = entry.path();
            let relative = path
                .strip_prefix(dir)
                .map_err(error)?
                .to_string_lossy()
                .replace('\\', "/");
            if !patterns.member_path(&relative) {
                continue;
            }
            if ty.is_symlink() || input::linked(&path) {
                // Only stop when an alias may hide a member. Don't traverse linked inputs.
                if path.is_dir() {
                    return Err(error(WORKSPACE_LIMIT));
                }
                continue;
            }
            if !ty.is_dir() {
                continue;
            }
            let candidate = path.join("package.json");
            if patterns.member(&relative) && exists(&candidate) {
                let child = read_manifest(&candidate, dir)?;
                let name = child["name"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| error(WORKSPACE_LIMIT))?;
                if lock_validation::name(name, "", "npm").is_err()
                    || workspace.members.len() >= MAX_INPUT_PACKAGES
                    || !workspace.names.insert(name.into())
                {
                    return Err(error(WORKSPACE_LIMIT));
                }
                workspace.members.insert(path.clone());
            }
            pending.push(path);
        }
    }
    Ok(Some(Rc::new(workspace)))
}

fn specifier<'a>(
    name: &'a str,
    spec: &'a str,
) -> std::result::Result<(&'a str, &'a str), &'static str> {
    let spec = spec.trim();
    let (name, spec) = if let Some(alias) = spec.strip_prefix("npm:") {
        lock_validation::locator(alias).unwrap_or((alias, ""))
    } else {
        (name, spec)
    };
    if name.len() > 214
        || lock_validation::name(name, "", "npm").is_err()
        || spec.len() > 256
        || spec.contains([':', '/', '\\', '@'])
        || lock_validation::source(spec)
        || !(spec.is_empty()
            || spec.parse::<Version>().is_ok()
            || comparator_sets(spec).is_some()
            || spec
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)))
    {
        return Err("only public registry versions, ranges, tags and npm aliases are supported");
    }
    Ok((name, spec))
}

enum Expansion {
    Ranges,
    Overrides,
    Shrinkwrap(&'static str),
}

fn enqueue(
    queue: &mut VecDeque<(String, Value, bool)>,
    queued: &mut usize,
    issues: &mut Vec<String>,
    edges: &Value,
    parent: &str,
    dev: Option<bool>,
    expansion: Expansion,
) -> Result<()> {
    // Arborist loads production, optional, then dev edges into one map.
    // Only a project root installs its own dev edges.
    let fields = [
        ("dependencies", false),
        ("optionalDependencies", false),
        ("devDependencies", true),
    ];
    let regular = fields
        .iter()
        .filter(|(_, dev_only)| !dev_only || dev.is_none())
        .filter_map(|(field, _)| edges[*field].as_object())
        .map(serde_json::Map::len)
        .sum::<usize>();
    let bundle_fields = ["bundleDependencies", "bundledDependencies"];
    let bundles = bundle_fields
        .iter()
        .filter_map(|key| edges[*key].as_array())
        .map(Vec::len)
        .sum::<usize>();
    let peers = edges["peerDependencies"]
        .as_object()
        .map_or(0, serde_json::Map::len);
    *queued += regular + bundles + peers;
    if *queued > MAX_INPUT_PACKAGES {
        return Err(over_input_cap());
    }
    let mut bundled = BTreeSet::new();
    for key in bundle_fields {
        match &edges[key] {
            Value::Array(names) => {
                for name in names {
                    if let Some(name) = name.as_str() {
                        bundled.insert(name);
                    } else {
                        issues.push(format!("Coverage: invalid {key} in {parent}"));
                    }
                }
            }
            Value::Bool(true) => {
                for field in ["dependencies", "optionalDependencies"] {
                    if let Some(deps) = edges[field].as_object() {
                        bundled.extend(deps.keys().map(String::as_str));
                    }
                }
            }
            Value::Null | Value::Bool(false) => {}
            _ => issues.push(format!("Coverage: invalid {key} in {parent}")),
        }
    }
    for name in &bundled {
        let name = lock_validation::display(name);
        issues.push(format!("Entry-level: bundled npm dependency {name} in {parent} was not checked: its bundled version is unknown"));
    }
    match &edges["peerDependencies"] {
        Value::Object(peers) => {
            for name in peers.keys() {
                let optional =
                    edges["peerDependenciesMeta"][name]["optional"].as_bool() == Some(true);
                let kind = if optional { "optional" } else { "required" };
                let name = lock_validation::display(name);
                issues.push(format!("Entry-level: {kind} npm peer {name} in {parent} was not checked: its installed version is unknown"));
            }
        }
        Value::Null => {}
        _ => issues.push(format!("Coverage: invalid peerDependencies in {parent}")),
    }
    if matches!(expansion, Expansion::Overrides) {
        return Ok(());
    }
    let mut merged = BTreeMap::new();
    for (field, dev_only) in fields {
        if dev_only && dev.is_some() {
            continue;
        }
        match &edges[field] {
            Value::Object(entries) => {
                merged.extend(
                    entries
                        .iter()
                        .filter(|(name, _)| !bundled.contains(name.as_str()))
                        .map(|(name, spec)| (name, (spec, dev.unwrap_or(dev_only)))),
                );
            }
            Value::Null => {}
            _ => issues.push(format!(
                "Coverage: invalid {field} in npm dependency metadata"
            )),
        }
    }
    if let Expansion::Shrinkwrap(reason) = expansion {
        issues.push(format!("Coverage: npm descendants of {parent} are unchecked because {reason}; scan with a supported lockfile"));
        for name in merged.keys() {
            let name = lock_validation::display(name);
            issues.push(format!(
                "Entry-level: npm dependency {name} in {parent} was not checked: {reason}"
            ));
        }
    } else {
        queue.extend(
            merged
                .into_iter()
                .map(|(name, (spec, dev))| (name.clone(), spec.clone(), dev)),
        );
    }
    Ok(())
}

struct Selection {
    version: String,
    edges: Value,
    shrinkwrap: Option<&'static str>,
    regions: Regions,
}

#[derive(Default)]
struct Presence {
    all: Regions,
    production: Regions,
}

fn resolve(
    manifest: &Value,
    path: &str,
    deadline: Instant,
    (overrides, overridden): (bool, &HashSet<&str>),
    workspaces: &[Rc<Workspace>],
    target: &Target,
    mut lookup: impl FnMut(&str, &str, &Regions) -> std::result::Result<Vec<Selection>, &'static str>,
) -> Result<(Vec<Package>, Vec<String>)> {
    let mut issues = vec![format!(
        "Coverage: {ESTIMATED}; scan a supported lockfile to verify the installed versions"
    )];
    if overrides {
        issues.push(
            "Coverage: npm overrides are present; only direct dependencies were resolved".into(),
        );
    }
    let (possible, reason) = match Regions::project(target) {
        Ok(project) => project,
        Err(reason) => {
            issues.push(format!("Coverage: npm dependencies were not checked because {reason}; scan a supported lockfile to verify the installed versions"));
            return Ok((Vec::new(), issues));
        }
    };
    let mut queued = 0;
    let mut edges = VecDeque::new();
    enqueue(
        &mut edges,
        &mut queued,
        &mut issues,
        manifest,
        "package.json",
        None,
        Expansion::Ranges,
    )?;
    let mut queue: VecDeque<_> = edges
        .drain(..)
        .map(|edge| (edge, possible.clone()))
        .collect();
    let mut requested = HashMap::<(String, String, bool), Regions>::new();
    let mut resolved = BTreeMap::<(String, String), Presence>::new();
    while let Some(((declared, spec, dev), regions)) = queue.pop_front() {
        let selection = (|| {
            check_time(deadline)?;
            let spec = spec
                .as_str()
                .ok_or("the npm dependency specifier is not a string")?;
            let (name, spec) = specifier(&declared, spec)?;
            if workspaces
                .iter()
                .any(|ws| ws.names.contains(&declared) || ws.names.contains(name))
            {
                return Err("the npm workspace provides a local package; check its own manifest or scan with a supported lockfile");
            }
            if overridden.contains(declared.as_str()) || overridden.contains(name) {
                return Err("an npm override may replace the declared version; scan with a supported lockfile");
            }
            let seen = requested
                .entry((name.to_owned(), spec.to_owned(), dev))
                .or_default();
            let remaining = regions.without(seen)?;
            if remaining.empty() {
                return Ok(None);
            }
            seen.extend(&remaining)?;
            let selections = lookup(name, spec, &remaining)?;
            Ok(Some((name, selections)))
        })();
        let (name, selections) = match selection {
            Ok(Some(outcome)) => outcome,
            Ok(None) => continue,
            Err(reason) => {
                issues.push(format!(
                    "Entry-level: npm dependency {} was not checked: {reason}",
                    lock_validation::display(&declared)
                ));
                if reason == TIME_LIMIT {
                    if !queue.is_empty() {
                        issues.push(format!("Coverage: {TIME_LIMIT}; {} remaining npm dependency entries were not checked", queue.len()));
                    }
                    break;
                }
                continue;
            }
        };
        for Selection {
            version,
            edges: dependencies,
            shrinkwrap,
            regions,
        } in selections
        {
            let parent = lock_validation::display(&format!("{name}@{version}"));
            let presence = resolved.entry((name.to_owned(), version)).or_default();
            let fresh = (|| {
                let remaining = regions.without(if dev {
                    &presence.all
                } else {
                    &presence.production
                })?;
                presence.all.extend(&remaining)?;
                if !dev {
                    presence.production.extend(&remaining)?;
                }
                Ok::<_, &'static str>(remaining)
            })();
            let fresh = match fresh {
                Ok(regions) if !regions.empty() => regions,
                Ok(_) => continue,
                Err(reason) => {
                    issues.push(format!(
                        "Entry-level: npm dependency {parent} was not fully checked: {reason}"
                    ));
                    continue;
                }
            };
            enqueue(
                &mut edges,
                &mut queued,
                &mut issues,
                &dependencies,
                &parent,
                Some(dev),
                if let Some(reason) = shrinkwrap {
                    Expansion::Shrinkwrap(reason)
                } else if overrides {
                    Expansion::Overrides
                } else {
                    Expansion::Ranges
                },
            )?;
            queue.extend(edges.drain(..).map(|edge| (edge, fresh.clone())));
        }
    }
    let mut packages = Vec::new();
    for ((name, version), presence) in resolved {
        if presence.all.empty() {
            continue;
        }
        let mut p = package(
            &name,
            &version,
            "npm",
            path,
            presence.production.empty(),
            "package.json",
        );
        p.extra
            .insert("dependency_source".into(), "npm-resolved-ranges".into());
        p.extra
            .insert("dependency_resolution".into(), ESTIMATED.into());
        match possible.without(&presence.all) {
            Ok(left) if left.empty() => {}
            _ => {
                p.extra
                    .insert("npm_node_targets".into(), presence.all.json());
                p.extra.insert("npm_node_project".into(), possible.json());
                p.extra
                    .insert("npm_node_reason".into(), Value::String(reason.into()));
            }
        }
        packages.push(p);
    }
    Ok((packages, issues))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn recorded(metadata: &[(&str, &str)]) -> Registry {
        Registry {
            cache: metadata
                .iter()
                .map(|&(name, body)| (name.into(), Ok(serde_json::from_str(body).unwrap())))
                .collect(),
            ..Registry::default()
        }
    }

    #[test]
    fn estimates_npm_releases_for_declared_node_targets() {
        let packument = r#"{
            "name":"serialize-javascript",
            "dist-tags":{"latest":"7.1.4"},
            "versions":{
                "6.0.2":{},
                "7.1.4":{"engines":{"node":">=20.0.0"}},
                "7.2.0":{"engines":{"node":">=22.0.0"}}
            }
        }"#;
        type Case<'a> = (
            &'a str,
            &'a str,
            &'a [(&'a str, &'a str)],
            &'a str,
            Option<&'a str>,
        );
        let cases: &[Case<'_>] = &[
            ("major wildcard", "18.x", &[], "6.0.2", None),
            ("bare major", "18", &[], "6.0.2", None),
            ("exact", "18.20.8", &[], "6.0.2", None),
            ("partial", "18.20", &[], "6.0.2", None),
            ("caret", "^18.13.0", &[], "6.0.2", None),
            ("tilde", "~18.20.0", &[], "6.0.2", None),
            (
                "comparator intersection",
                ">= 18.0.0 < 19",
                &[],
                "6.0.2",
                None,
            ),
            ("hyphen range", "16 - 18", &[], "6.0.2", None),
            ("two compatible lines", "16.x || 18.x", &[], "6.0.2", None),
            (
                "two different lines",
                "18.x || 20.x",
                &[],
                "",
                Some("spans compatible"),
            ),
            (
                "latest beats a higher compatible version",
                "22",
                &[],
                "7.1.4",
                None,
            ),
            (
                "patch-dependent target",
                "19.8 - 20.2",
                &[],
                "",
                Some("spans compatible"),
            ),
            ("missing target", "", &[], "", Some("does not declare")),
            ("open target", ">=18", &[], "", Some("spans compatible")),
            (
                "invalid target",
                "18.x || applesauce",
                &[],
                "",
                Some("unsupported"),
            ),
            (
                "explicit prerelease",
                "20.0.0-rc.1",
                &[],
                "",
                Some("unsupported"),
            ),
            (
                "nvm by itself",
                "",
                &[(".nvmrc", "\n# runtime\nv18.20.8 # pinned\n")],
                "6.0.2",
                None,
            ),
            (
                "node-version by itself",
                "",
                &[(".node-version", "18.20\r\n")],
                "6.0.2",
                None,
            ),
            (
                "nvm refines an open range",
                ">=18",
                &[(".nvmrc", "18.20.8")],
                "6.0.2",
                None,
            ),
            (
                "conflicting Node sources",
                "18.x",
                &[(".node-version", "20")],
                "",
                Some("conflicting"),
            ),
            (
                "conflicting version files",
                "",
                &[(".node-version", "20"), (".nvmrc", "18")],
                "",
                Some("conflicting"),
            ),
            (
                "moving LTS alias",
                "",
                &[(".nvmrc", "lts/*")],
                "",
                Some("dynamic"),
            ),
            (
                "malformed nvmrc",
                "",
                &[(".nvmrc", "18\n18.20.8\n")],
                "",
                Some("unsupported"),
            ),
        ];

        // Collect all mismatches so a mutation run shows every affected case.
        let mut failures = Vec::new();
        for &(label, engine, files, expected, gap) in cases {
            let repo = tempfile::tempdir().unwrap();
            let manifest = repo.path().join("package.json");
            let mut body = json!({"dependencies": {"serialize-javascript": "^6 || ^7"}});
            if !engine.is_empty() {
                body["engines"] = json!({"node": engine});
            }
            fs::write(&manifest, body.to_string()).unwrap();
            for (relative, text) in files {
                let path = repo.path().join(relative);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, text).unwrap();
            }
            let mut registry = recorded(&[("serialize-javascript", packument)]);
            let (packages, issues) = registry.read(&manifest, repo.path()).unwrap();
            let versions: Vec<_> = packages.iter().map(|p| p.version.as_str()).collect();
            if let Some(reason @ ("unsupported" | "dynamic" | "conflicting")) = gap {
                if !packages.is_empty() || !issues.iter().any(|issue| issue.contains(reason)) {
                    failures.push(format!("{label}: {packages:?}, {issues:?}"));
                }
                continue;
            }
            let expected = if gap.is_some() {
                &["6.0.2", "7.1.4"][..]
            } else {
                &[expected][..]
            };
            if versions != expected
                || packages.iter().any(|p| match gap {
                    Some(reason) => !p.extra["npm_node_reason"]
                        .as_str()
                        .is_some_and(|why| why.contains(reason)),
                    None => p.extra.get("npm_node_targets").is_some(),
                })
                || issues.len() != 1
            {
                failures.push(format!("{label}: {versions:?}, {issues:?}"));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn uses_node_evidence_from_the_package_directory() {
        const WORKFLOW: &str = ".github/workflows/pipeline.yml";
        const DOCS_JOB: &str = "
jobs:
  app:
    container: node:22
    steps:
      - run: npm install
  docs:
    defaults:
      run:
        working-directory: docs
    steps:
      - uses: actions/setup-node@v4
        with:
          node-version: 18
      - run: npm install
";
        let metadata = r#"{"name":"serialize-javascript","dist-tags":{"latest":"7.1.4"},
            "versions":{"6.0.2":{},"7.1.4":{"engines":{"node":">=20"}}}}"#;
        let workspace = r#"{"name":"workspace","engines":{"node":"18"},"workspaces":["apps/web"]}"#;
        type Case<'a> = (&'a str, &'a str, &'a str, &'a [(&'a str, &'a str)], &'a str);
        #[rustfmt::skip]
        let cases: &[Case<'_>] = &[
            ("docs job and a multi-line engine", "", "18 || 22", &[(WORKFLOW, DOCS_JOB), ("docs/package.json", "{}")], "spans compatible"),
            ("docs job and an explicit root target", "", "22", &[(WORKFLOW, DOCS_JOB), ("docs/.nvmrc", "18")], "7.1.4"),
            ("only workflow evidence", "", "", &[(WORKFLOW, DOCS_JOB)], "does not declare"),
            ("quoted setup version", "", "", &[(WORKFLOW, "jobs: {docs: {steps: [{uses: actions/setup-node@v4, with: {node-version: '18.x'}}]}}")], "does not declare"),
            ("workflow matrix", "", "22", &[(WORKFLOW, "jobs: {test: {steps: [{uses: actions/setup-node@v4, with: {node-version: '\u{24}{{ matrix.node }}'}}]}}")], "7.1.4"),
            ("workflow-only version file", "", "", &[(WORKFLOW, "jobs: {test: {steps: [{uses: actions/setup-node@v4, with: {node-version-file: ci/.node-version}}]}}"), ("ci/.node-version", "18")], "does not declare"),
            ("unreadable workflow syntax", "", "18", &[(WORKFLOW, "jobs: [")], "6.0.2"),
            ("workspace root overrides member engine", "apps/web", "22", &[("package.json", workspace), (WORKFLOW, DOCS_JOB)], "6.0.2"),
            ("workspace member inherits root engine", "apps/web", "", &[("package.json", workspace)], "6.0.2"),
            ("workspace root checks conflicting evidence", "apps/web", "", &[("package.json", workspace), (".node-version", "22"), (WORKFLOW, DOCS_JOB)], "conflicting"),
            ("nearest directory shadows farther other filename", "apps/web", "", &[("apps/.node-version", "22"), (".nvmrc", "18")], "7.1.4"),
            ("local file refines member engine", "apps/web", "18 || 22", &[("apps/web/.nvmrc", "# pinned runtime\nv22.1.0"), ("apps/.nvmrc", "18")], "7.1.4"),
            ("member engine and nearest pin conflict", "apps/web", "18", &[("apps/.nvmrc", "22")], "conflicting"),
            ("same-scope pins conflict", "apps/web", "", &[("apps/.nvmrc", "18"), ("apps/.node-version", "22")], "conflicting"),
            ("nested repository boundary", "apps/web", "", &[("apps/.git", "gitdir: elsewhere"), (".nvmrc", "18")], "does not declare"),
            ("selected subdirectory inherits repository pin", "apps/web", "", &[(".git/HEAD", "ref: refs/heads/main"), (".node-version", "22")], "7.1.4"),
        ];
        let mut failures = Vec::new();
        for &(label, dir, engine, files, expected) in cases {
            let repo = tempfile::tempdir().unwrap();
            let dir = repo.path().join(dir);
            let manifest = dir.join("package.json");
            let mut body = json!({"name":"app","dependencies":{"serialize-javascript":"^6 || ^7"}});
            if !engine.is_empty() {
                body["engines"] = json!({"node":engine});
            }
            fs::create_dir_all(&dir).unwrap();
            fs::write(&manifest, body.to_string()).unwrap();
            for (path, content) in files {
                let path = repo.path().join(path);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, content).unwrap();
            }
            let root = if label == "selected subdirectory inherits repository pin" {
                &dir
            } else {
                repo.path()
            };
            let (packages, issues) = recorded(&[("serialize-javascript", metadata)])
                .read(&manifest, root)
                .unwrap();
            let ok = if expected.parse::<Version>().is_ok() {
                packages.len() == 1
                    && packages[0].version == expected
                    && packages[0].extra.get("npm_node_targets").is_none()
            } else if expected == "conflicting" {
                packages.is_empty() && issues.iter().any(|issue| issue.contains(expected))
            } else {
                packages.len() == 2
                    && packages.iter().all(|p| {
                        p.extra["npm_node_reason"]
                            .as_str()
                            .is_some_and(|why| why.contains(expected))
                    })
            };
            if !ok {
                failures.push(format!("{label}: {packages:?}, {issues:?}"));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn workspace_members_share_the_install_runtime() {
        let metadata = r#"{"name":"serialize-javascript","dist-tags":{"latest":"7.1.4"},
            "versions":{"6.0.2":{},"7.1.4":{"engines":{"node":">=20"}}}}"#;
        #[rustfmt::skip]
        let cases = [
            ("root engine", "22", "", "18", "", "", "7.1.4"),
            ("root pin", "", "22", "18", "18", "", "7.1.4"),
            ("intermediate pin", "22", "", "18 || 22", "", "18", "7.1.4"),
            ("member conflict", "22", "22", "22", "18", "", "7.1.4"),
            ("malformed member pin", "22", "", "", "lts/*", "", "7.1.4"),
            ("malformed member engine", "22", "", "moving", "", "", "7.1.4"),
            ("older root", "18", "", "22", "22", "", "6.0.2"),
            ("older root pin", "", "18", "", "22", "22", "6.0.2"),
            ("root pin narrows range", ">=18", "22", ">=16", "18", "", "7.1.4"),
            ("conflicting root evidence", "18", "22", "22", "", "", "conflicting"),
            ("no root evidence", "", "", "22", "22", "", "does not declare"),
            ("noncontiguous root range", "18 || 22", "", "22", "22", "", "spans compatible"),
        ];
        let mut failures = Vec::new();
        for (label, root_engine, root_pin, member_engine, member_pin, intermediate_pin, expected) in
            cases
        {
            let repo = tempfile::tempdir().unwrap();
            let root = repo.path();
            let member = root.join("packages/app");
            fs::create_dir_all(&member).unwrap();
            let mut project = json!({"private":true,"workspaces":{"packages":["packages/*"]}});
            let mut app = json!({"name":"app","dependencies":{"serialize-javascript":"^6 || ^7"}});
            for (manifest, engine) in [(&mut project, root_engine), (&mut app, member_engine)] {
                if !engine.is_empty() {
                    manifest["engines"] = json!({"node": engine});
                }
            }
            fs::write(root.join("package.json"), project.to_string()).unwrap();
            let manifest = member.join("package.json");
            fs::write(&manifest, app.to_string()).unwrap();
            for (pin, value) in [
                (root.join(".nvmrc"), root_pin),
                (member.join(".node-version"), member_pin),
                (root.join("packages/.nvmrc"), intermediate_pin),
            ] {
                if !value.is_empty() {
                    fs::write(pin, value).unwrap();
                }
            }
            let (packages, issues) = recorded(&[("serialize-javascript", metadata)])
                .read(&manifest, root)
                .unwrap();
            let ok = if expected.parse::<Version>().is_ok() {
                packages.len() == 1
                    && packages[0].version == expected
                    && packages[0].extra.get("npm_node_targets").is_none()
            } else if expected == "conflicting" {
                packages.is_empty() && issues.iter().any(|issue| issue.contains(expected))
            } else {
                packages.len() == 2
                    && packages.iter().all(|p| {
                        p.extra["npm_node_reason"]
                            .as_str()
                            .is_some_and(|why| why.contains(expected))
                    })
            };
            if !ok {
                failures.push(format!("{label}: {packages:?}, {issues:?}"));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn node_uncertainty_tracks_changes_to_the_winning_release() {
        #[rustfmt::skip]
        let cases = [
            ("identical engines", "", json!(">=10"), json!(">=10"), None, false, "1.0.2"),
            ("semantically equal engines", "", json!(">=10.0.0"), json!(">=10"), None, false, "1.0.2"),
            ("wildcard and absent engines", "", Value::Null, json!("*"), None, false, "1.0.2"),
            ("implicit stable universe", "", Value::Null, json!(">=0"), None, false, "1.0.2"),
            ("winner compatible wherever older release is", "", json!(">=20"), json!(">=18"), None, false, "1.0.2"),
            ("nested engine unions", "", json!("10 || 20"), json!(">=10 <21"), None, false, "1.0.2"),
            ("different engines equal within target", ">=18", json!(">=18"), json!(">=10"), None, false, "1.0.2"),
            ("different engines disjoint within target", "<10", json!(">=10"), json!(">=20"), None, false, "1.0.2"),
            ("latest equals fallback", "", json!(">=10"), json!(">=10"), Some("1.0.2"), false, "1.0.2"),
            ("latest is incompatible throughout", "18", json!(">=20"), json!(">=18"), Some("1.0.1"), false, "1.0.2"),
            ("older latest can overtake fallback", "", json!(">=10"), json!(">=10"), Some("1.0.1"), false, ""),
            ("older latest wins on entire open target", ">=18", json!(">=10"), json!(">=10"), Some("1.0.1"), false, "1.0.1"),
            ("always-compatible older wins", "18", json!(">=10"), json!(">=20"), None, false, "1.0.1"),
            ("older wins when newer incompatible", ">=18", json!(">=10"), json!(">=20"), None, false, ""),
            ("equal probes miss an intermediate winner", "18 - 22", json!("20"), json!(">=18 <20 || >=21"), None, false, ""),
            ("only deprecated version can be compatible", "", json!(">=20"), json!(">=18"), None, true, ""),
            ("higher deprecated version stays behind", "", json!(">=10"), json!(">=20"), None, true, "1.0.1"),
        ];
        let mut failures = Vec::new();
        for (label, target, older, newer, latest, deprecated, expected) in cases {
            let repo = tempfile::tempdir().unwrap();
            let manifest = repo.path().join("package.json");
            let mut body = json!({"name":"example","version":"1.0.0","license":"ISC","dependencies":{"example":"~1.0.0"}});
            if !target.is_empty() {
                body["engines"] = json!({"node":target});
            }
            fs::write(&manifest, body.to_string()).unwrap();
            let packument = json!({
                "name":"example",
                "versions":{"1.0.1":{"engines":{"node":older}},"1.0.2":{"engines":{"node":newer},"deprecated":deprecated}},
                "dist-tags": if let Some(latest) = latest {json!({"latest":latest})} else {json!({})},
            }).to_string();
            let (packages, issues) = recorded(&[("example", &packument)])
                .read(&manifest, repo.path())
                .unwrap();
            let ok = if expected.is_empty() {
                packages.len() == 2
                    && packages
                        .iter()
                        .all(|p| p.extra.get("npm_node_targets").is_some())
            } else {
                packages.len() == 1
                    && packages[0].version == expected
                    && packages[0].extra.get("npm_node_targets").is_none()
            };
            if !ok {
                failures.push(format!("{label}: {packages:?}, {issues:?}"));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn npm_advisories_follow_all_eligible_node_paths() {
        use crate::scanner::feeds::{self, FeedSource};
        struct Advisories;
        impl FeedSource for Advisories {
            fn get(&mut self, url: &str, body: Option<&Value>) -> Result<Value> {
                let data = if url == feeds::KEV {
                    json!({"vulnerabilities":[]})
                } else if url.ends_with("/querybatch") {
                    let results: Vec<_> = body.unwrap()["queries"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|query| {
                            let name = query["package"]["name"].as_str().unwrap();
                            let mut vulns = vec![json!({"id":format!("GHSA-{name}")})];
                            if name == "brace-expansion" && query["version"] == "2.0.0" {
                                vulns.push(json!({"id":"GHSA-brace-expansion-new"}));
                            }
                            json!({"vulns":vulns})
                        })
                        .collect();
                    json!({"results":results})
                } else if let Some(name) = url.split("/vulns/GHSA-").nth(1) {
                    json!({"id":format!("GHSA-{name}"),"affected":[
                        {"package":{"name":name.strip_suffix("-new").unwrap_or(name),"ecosystem":"npm"},
                         "ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}
                    ]})
                } else {
                    panic!("unexpected feed route: {url}");
                };
                Ok(json!({"data":data,"source_url":url,"fetched_at":"2026-11-30T00:00:00Z"}))
            }
        }

        // Every queried package has an advisory. The independent paths must still reach OSV.
        let versions = json!({
            "9.0.9": {"dependencies":{"brace-expansion":"1.0.0"},"_hasShrinkwrap":false},
            "10.0.0": {"engines":{"node":">=20"},"dependencies":{"brace-expansion":"2.0.0"},"_hasShrinkwrap":false}
        });
        let brace = r#"{"name":"brace-expansion","versions":{"1.0.0":{},"2.0.0":{
            "optionalDependencies":{"leaf":"1.0.0"},"_hasShrinkwrap":false}}}"#;
        let leaf = r#"{"name":"leaf","versions":{"1.0.0":{"dependencies":{"minimatch":"^9 || 10.0.0"},"_hasShrinkwrap":false}}}"#;
        let parent = r#"{"name":"parent","versions":{"1.0.0":{"dependencies":{"minimatch":"^9 || 10.0.0"},"_hasShrinkwrap":false}}}"#;
        let dependency = json!({"minimatch":"^9 || 10.0.0"});
        let invariant = [
            ("brace-expansion", "1.0.0"),
            ("brace-expansion", "2.0.0"),
            ("minimatch", "9.0.9"),
            ("minimatch", "10.0.0"),
        ];
        #[rustfmt::skip]
        let cases = [
            ("direct union", "18 || 22", true, json!({"dependencies":dependency}), invariant.to_vec(), true, true),
            ("optional range", "18 || 22", true, json!({"optionalDependencies":{"minimatch":">=9 <11"}}), invariant.to_vec(), true, true),
            ("dev comparator", "18 || 22", true, json!({"devDependencies":{"minimatch":">= 9.0.0 <= 10.0.0"}}), invariant.to_vec(), true, true),
            ("alias with whitespace", "18 || 22", true, json!({"dependencies":{"matcher":" npm:minimatch@9 - 10 "}}), invariant.to_vec(), true, true),
            ("fallback without latest", "18 || 22", false, json!({"dependencies":dependency}), invariant.to_vec(), true, true),
            ("workflow-free and no engine", "", true, json!({"dependencies":dependency}), invariant.to_vec(), true, true),
            ("npm init with a deterministic semver range", "", true, json!({"name":"example","version":"1.0.0","license":"ISC","dependencies":{"minimatch":"^9 || 10.0.0","semver":"~7.2.0"}}), [&invariant[..], &[("semver", "7.2.3")]].concat(), true, true),
            ("fallback and no engine", "", false, json!({"dependencies":dependency}), invariant.to_vec(), true, true),
            ("open engine", ">=18", true, json!({"dependencies":dependency}), invariant.to_vec(), true, true),
            ("uncertain grandchild of a pinned root", "18 || 22", true, json!({"dependencies":{"parent":"1.0.0"}}), [&invariant[..], &[("parent", "1.0.0")]].concat(), true, true),
            ("independent child stays checked", "18 || 22", true, json!({"dependencies":{"minimatch":"^9 || ^10","brace-expansion":"1.0.0"}}), vec![invariant[0], invariant[2], invariant[3]], true, true),
            ("same release via explicit tag and cyclic child", "18 || 22", true, json!({"dependencies":{"a-range":"npm:minimatch@^9 || ^10","z-pin":"npm:minimatch@latest"}}), vec![invariant[1], invariant[1], invariant[3], ("leaf", "1.0.0")], false, false),
            ("cycle reached independently", "18 || 22", true, json!({"dependencies":{"leaf":"1.0.0","minimatch":"^9 || ^10"}}), [&invariant[..], &[("leaf", "1.0.0")]].concat(), false, true),
            ("Node 18 cannot reach the Node 22 subtree", "18.20.8", true, json!({"dependencies":dependency}), vec![invariant[0], invariant[2]], false, false),
            ("Node 22 cannot reach the Node 18 subtree", "22.23.3", true, json!({"dependencies":dependency}), vec![invariant[1], invariant[1], invariant[3], ("leaf", "1.0.0")], false, false),
        ];
        let mut failures = Vec::new();
        for (label, engine, latest, mut body, mut expected, leaf_gap, brace_gap) in cases {
            let minimatch = json!({"name":"minimatch","versions":versions,
                "dist-tags":if latest { json!({"latest":"10.0.0"}) } else { json!({}) }
            })
            .to_string();
            let repo = tempfile::tempdir().unwrap();
            let manifest = repo.path().join("package.json");
            if !engine.is_empty() {
                body["engines"] = json!({"node":engine});
            }
            fs::write(&manifest, body.to_string()).unwrap();
            let (packages, issues) = recorded(&[
                ("minimatch", &minimatch),
                ("brace-expansion", brace),
                ("leaf", leaf),
                ("parent", parent),
                (
                    "semver",
                    r#"{"name":"semver","versions":{
                    "7.2.0":{"engines":{"node":">=10"}},
                    "7.2.1":{"engines":{"node":">=10"}},
                    "7.2.2":{"engines":{"node":">=10"}},
                    "7.2.3":{"engines":{"node":">=10"}}
                }}"#,
                ),
            ])
            .read(&manifest, repo.path())
            .unwrap();
            let result = feeds::scan(&packages, &mut Advisories).unwrap();
            assert_eq!(result["errors"], json!([]), "{label}: {result:?}");
            let mut found: Vec<_> = result["findings"]
                .as_array()
                .unwrap()
                .iter()
                .map(|finding| {
                    let package = &finding["package"];
                    (
                        package["name"].as_str().unwrap(),
                        package["version"].as_str().unwrap(),
                    )
                })
                .collect();
            found.sort_unstable();
            expected.sort_unstable();
            let gaps = result["not_assessed"].as_array().unwrap();
            let unchecked = |name: &str| {
                gaps.iter().any(|gap| {
                    gap["source"] == "coverage:npm-node"
                        && gap["reason"]
                            .as_str()
                            .is_some_and(|reason| reason.starts_with(name))
                })
            };
            if found != expected
                || unchecked("GHSA-leaf ") != leaf_gap
                || unchecked("GHSA-brace-expansion-new ") != brace_gap
                || gaps.len() != usize::from(leaf_gap) + usize::from(brace_gap)
                || issues.len() != 1
            {
                failures.push(format!("{label}: {found:?}, {gaps:?}, {issues:?}"));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn carries_project_node_to_transitives_and_keeps_incompatible_pins() {
        let repo = tempfile::tempdir().unwrap();
        let manifest = repo.path().join("package.json");
        fs::write(
            &manifest,
            r#"{"engines":{"node":"18.x"},"dependencies":{"parent":"1.0.0", "tagged":"latest"}}"#,
        )
        .unwrap();
        let mut registry = recorded(&[
            (
                "parent",
                r#"{"name":"parent","versions":{"1.0.0":{
                "engines":{"node":">=20"},"dependencies":{"child":"^6 || ^7"},
                "_hasShrinkwrap":false
            }}}"#,
            ),
            (
                "child",
                r#"{"name":"child","versions":{
                "6.0.1":{},"6.0.2":{"deprecated":"old","engines":{"node":"^18"}},
                "7.1.4":{"engines":{"node":">=20"}}
            }}"#,
            ),
            (
                "tagged",
                r#"{"name":"tagged","dist-tags":{"latest":"7.1.4"},"versions":{
                "6.0.2":{},"7.1.4":{"engines":{"node":">=20"},"deprecated":"old"}
            }}"#,
            ),
        ]);
        let (packages, issues) = registry.read(&manifest, repo.path()).unwrap();
        let selected: Vec<_> = packages
            .iter()
            .map(|p| (p.name.as_str(), p.version.as_str()))
            .collect();
        assert_eq!(
            selected,
            [("child", "6.0.1"), ("parent", "1.0.0"), ("tagged", "7.1.4")]
        );
        assert_eq!(issues.len(), 1);
    }

    #[test]
    fn npm_fallback_prioritizes_compatibility_then_deprecation_and_version() {
        let repo = tempfile::tempdir().unwrap();
        let manifest = repo.path().join("package.json");
        // The engine union covers the target by combining two comparator sets.
        fs::write(
            &manifest,
            r#"{"engines":{"node":"18.x"},"dependencies":{"mixed":"*","none":"*","split":"*","older":"*"}}"#,
        ).unwrap();
        let mut registry = recorded(&[
            (
                "mixed",
                r#"{"name":"mixed","dist-tags":{"latest":"6.0.0"},"versions":{
                "6.0.0":{"engines":{"node":">=22"}},
                "6.1.0":{"engines":{"node":">=20"}},
                "6.2.0":{"deprecated":"old","engines":{"node":"^18"}},
                "6.3.0":{"engines":{"node":">=20"}}
            }}"#,
            ),
            (
                "none",
                r#"{"name":"none","dist-tags":{"latest":"6.0.0"},"versions":{
                "6.0.0":{"engines":{"node":">=20"}},
                "6.1.0":{"engines":{"node":">=20"}},
                "6.2.0":{"deprecated":"old","engines":{"node":">=20"}}
            }}"#,
            ),
            (
                "split",
                r#"{"name":"split","dist-tags":{"latest":"6.0.0"},"versions":{
                "6.0.0":{"engines":{"node":"18.0 - 18.9 || >=18.10.0 <19"}},
                "6.1.0":{}
            }}"#,
            ),
            (
                "older",
                r#"{"name":"older","dist-tags":{"latest":"6.0.0"},"versions":{
                "6.0.0":{"deprecated":"old"},
                "6.1.0":{},
                "6.2.0":{},
                "6.3.0":{"deprecated":"old"}
            }}"#,
            ),
        ]);
        let (packages, issues) = registry.read(&manifest, repo.path()).unwrap();
        let selected: Vec<_> = packages
            .iter()
            .map(|p| (p.name.as_str(), p.version.as_str()))
            .collect();
        assert_eq!(
            selected,
            [
                ("mixed", "6.2.0"),
                ("none", "6.1.0"),
                ("older", "6.2.0"),
                ("split", "6.0.0")
            ]
        );
        assert_eq!(issues.len(), 1);
    }

    #[test]
    fn partitions_patch_ranges_when_fallback_winners_change() {
        let repo = tempfile::tempdir().unwrap();
        let manifest = repo.path().join("package.json");
        fs::write(
            &manifest,
            r#"{"engines":{"node":"18.x"},"dependencies":{"child":"*","tagged":"*"}}"#,
        )
        .unwrap();
        let versions = r#"{
            "6.0.1":{"engines":{"node":"<18.20.0"}},
            "6.0.2":{"engines":{"node":">=18.20.0"}}
        }"#;
        let child = format!(r#"{{"name":"child","versions":{versions}}}"#);
        let tagged = format!(
            r#"{{"name":"tagged","dist-tags":{{"latest":"6.0.1"}},"versions":{versions}}}"#
        );
        let mut registry = recorded(&[("child", &child), ("tagged", &tagged)]);
        let (packages, issues) = registry.read(&manifest, repo.path()).unwrap();
        let choices: Vec<_> = packages
            .iter()
            .map(|p| {
                (
                    p.name.as_str(),
                    p.version.as_str(),
                    p.extra["npm_node_targets"].clone(),
                )
            })
            .collect();
        assert_eq!(
            choices,
            [
                ("child", "6.0.1", json!([">=18.0.0 <18.20.0"])),
                ("child", "6.0.2", json!([">=18.20.0 <19.0.0"])),
                ("tagged", "6.0.1", json!([">=18.0.0 <18.20.0"])),
                ("tagged", "6.0.2", json!([">=18.20.0 <19.0.0"])),
            ]
        );
        assert_eq!(issues.len(), 1);
    }

    #[test]
    fn root_dependency_overlaps_match_npm_lockfile_versions_and_scope() {
        // Recorded with fresh npm 10 and 11 lockfile-only installs.
        let cases = [
            (
                r#"{"dependencies":{"minimist":"1.2.0"},"devDependencies":{"minimist":"1.2.8"}}"#,
                "1.2.8",
                true,
            ),
            (
                r#"{"dependencies":{"minimist":"1.2.8"},"devDependencies":{"minimist":"1.2.0"}}"#,
                "1.2.0",
                true,
            ),
            (
                r#"{"devDependencies":{"minimist":"1.2.0"},"dependencies":{"minimist":"1.2.8"}}"#,
                "1.2.0",
                true,
            ),
            (
                r#"{"optionalDependencies":{"minimist":"1.2.0"},"devDependencies":{"minimist":"1.2.8"}}"#,
                "1.2.8",
                true,
            ),
            (
                r#"{"optionalDependencies":{"minimist":"1.2.8"},"devDependencies":{"minimist":"1.2.0"}}"#,
                "1.2.0",
                true,
            ),
            (
                r#"{"dependencies":{"minimist":"1.2.8"},"optionalDependencies":{"minimist":"1.2.8"},"devDependencies":{"minimist":"1.2.0"}}"#,
                "1.2.0",
                true,
            ),
            (
                r#"{"dependencies":{"minimist":"^1.2.8"},"devDependencies":{"minimist":"1.2.0"}}"#,
                "1.2.0",
                true,
            ),
            (
                r#"{"dependencies":{"minimist":"1.2.0"},"devDependencies":{"minimist":"1.2.0"}}"#,
                "1.2.0",
                true,
            ),
            (r#"{"devDependencies":{"minimist":"1.2.0"}}"#, "1.2.0", true),
            (r#"{"dependencies":{"minimist":"1.2.0"}}"#, "1.2.0", false),
            (
                r#"{"dependencies":{"minimist":"1.2.8"},"optionalDependencies":{"minimist":"1.2.0"}}"#,
                "1.2.0",
                false,
            ),
            (
                r#"{"dependencies":{"minimist":"1.2.0"},"optionalDependencies":{"minimist":"1.2.8"}}"#,
                "1.2.8",
                false,
            ),
        ];
        let repo = tempfile::tempdir().unwrap();
        let manifest = repo.path().join("package.json");
        let mut registry = recorded(&[(
            "minimist",
            r#"{"name":"minimist","versions":{"1.2.0":{},"1.2.8":{}}}"#,
        )]);
        for (body, version, is_dev) in cases {
            fs::write(&manifest, body).unwrap();
            let (packages, issues) = registry.read(&manifest, repo.path()).unwrap();
            let installed: Vec<_> = packages
                .iter()
                .map(|p| {
                    (
                        p.name.as_str(),
                        p.version.as_str(),
                        p.scope == "likely-dev-only",
                    )
                })
                .collect();
            assert_eq!(installed, [("minimist", version, is_dev)], "{body}");
            assert_eq!(issues.len(), 1, "{body}: {issues:?}");
        }
    }

    #[test]
    fn equal_node_boundaries_keep_partial_coverage_and_detect_conflicts() {
        let repo = tempfile::tempdir().unwrap();
        let manifest = repo.path().join("package.json");
        for (project, old_engine, new_engine, old_wins) in [
            (
                ">=18.0.0 <20.0.0",
                "18.12.0 - 20.0.0",
                ">=20.0.0",
                ">=18.12.0 <20.0.0",
            ),
            (
                "18.0.0 - 20.0.0",
                "<=20.0.0",
                ">=20.0.0",
                ">=18.0.0 <20.0.0",
            ),
            (
                "<=20.0.0",
                "16.0.0 - 20.0.0",
                ">=20.0.0",
                ">=16.0.0 <20.0.0",
            ),
            ("*", ">=16.0.0 <=20.0.0", ">=20.0.0", ">=16.0.0 <20.0.0"),
            ("*", "16.0.0 - 20.0.0", ">=20.0.0", ">=16.0.0 <20.0.0"),
            ("*", "18.0.0", "20.0.0", ">=18.0.0 <18.0.1"),
            (
                "18.x",
                ">=18.0.0-0 <18.0.0 || 18.0.1",
                ">18.0.1",
                ">=18.0.1 <18.0.2",
            ),
        ] {
            fs::write(
                &manifest,
                json!({"engines":{"node":project},"dependencies":{"foo":"^1 || ^2"}}).to_string(),
            )
            .unwrap();
            let packument = json!({
                "name":"foo", "dist-tags":{"latest":"2.0.0"},
                "versions":{
                    "1.0.0":{"engines":{"node":old_engine}},
                    "2.0.0":{"engines":{"node":new_engine}}
                }
            })
            .to_string();
            let (packages, issues) = recorded(&[("foo", &packument)])
                .read(&manifest, repo.path())
                .unwrap();
            assert_eq!(issues.len(), 1, "{project}, {old_engine}: {issues:?}");
            assert_eq!(packages.len(), 2, "{project}, {old_engine}");
            assert_eq!(packages[0].version, "1.0.0");
            assert_eq!(
                packages[0].extra["npm_node_targets"],
                json!([old_wins]),
                "{project}, {old_engine}"
            );
        }

        for project in [">=18.0.0 <20.0.0", "<20.0.0 <=20.0.0", "<=20.0.0 <20.0.0"] {
            let body = json!({"engines":{"node":project}});
            fs::write(repo.path().join(".nvmrc"), "20.0.0").unwrap();
            let result = node_target::project(&body, repo.path(), repo.path());
            assert_eq!(
                result.err(),
                Some("the project declares conflicting Node versions"),
                "{project}"
            );
        }
    }

    #[test]
    fn region_limit_preserves_independent_npm_findings() {
        let repo = tempfile::tempdir().unwrap();
        let manifest = repo.path().join("package.json");
        fs::write(
            &manifest,
            r#"{"dependencies":{"many":"*", "pinned":"1.0.0"}}"#,
        )
        .unwrap();
        // Five candidate releases carve a total of 75 holes out of the target.
        let versions: serde_json::Map<_, _> = (0..5)
            .map(|release| {
                let engine = (0..15)
                    .map(|offset| format!("{}.0.0", (release * 15 + offset + 1) * 2))
                    .collect::<Vec<_>>()
                    .join(" || ");
                (format!("{release}.0.0"), json!({"engines":{"node":engine}}))
            })
            .collect();
        let packument = json!({"name":"many", "versions":versions}).to_string();
        let (packages, issues) = recorded(&[
            ("many", &packument),
            ("pinned", r#"{"name":"pinned","versions":{"1.0.0":{}}}"#),
        ])
        .read(&manifest, repo.path())
        .unwrap();
        assert!(
            issues
                .iter()
                .any(|issue| issue.contains(r#""many" was not checked"#)
                    && issue.contains(node_target::REGION_LIMIT)),
            "{issues:?}"
        );
        assert_eq!(
            packages.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
            ["pinned"]
        );
    }

    #[test]
    fn candidate_limit_preserves_independent_npm_findings() {
        let repo = tempfile::tempdir().unwrap();
        let manifest = repo.path().join("package.json");
        fs::write(
            &manifest,
            r#"{"dependencies":{"many":"*", "pinned":"1.0.0"}}"#,
        )
        .unwrap();
        let versions: serde_json::Map<_, _> = (0..40)
            .map(|major| {
                (
                    format!("{major}.0.0"),
                    json!({"engines":{"node":format!("{major}.0.0")}}),
                )
            })
            .collect();
        let packument = json!({"name":"many", "versions":versions}).to_string();
        let (packages, issues) = recorded(&[
            ("many", &packument),
            ("pinned", r#"{"name":"pinned","versions":{"1.0.0":{}}}"#),
        ])
        .read(&manifest, repo.path())
        .unwrap();
        assert_eq!(
            packages.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
            ["pinned"]
        );
        assert!(
            issues
                .iter()
                .any(|issue| issue.contains(r#""many" was not checked"#)
                    && issue.contains("candidate release limit")),
            "{issues:?}"
        );
    }

    #[test]
    fn ignores_prerelease_clauses_when_the_range_contains_a_wildcard() {
        let repo = tempfile::tempdir().unwrap();
        let manifest = repo.path().join("package.json");
        fs::write(
            &manifest,
            r#"{"dependencies":{"item":"^2.0.0-beta.1 || *"}}"#,
        )
        .unwrap();
        let mut registry = recorded(&[(
            "item",
            r#"{"name":"item","versions":{"1.9.0":{},"2.0.0-beta.2":{}}}"#,
        )]);
        let (packages, _) = registry.read(&manifest, repo.path()).unwrap();
        assert_eq!(packages[0].version, "1.9.0");
    }

    #[test]
    fn resolves_registry_ranges_and_keeps_production_scope_through_cycles() {
        let fixture = |name, tags, versions| {
            serde_json::from_str::<Metadata>(
                &json!({
                    "name": name, "dist-tags": tags, "versions": versions
                })
                .to_string(),
            )
            .unwrap()
        };
        let registry = BTreeMap::from([
            (
                "prod",
                fixture(
                    "prod",
                    json!({"latest":"1.2.0"}),
                    json!({
                        "1.2.0":{"dependencies":{"mid":"^0.3"}},
                        "1.3.0":{"dependencies":{"wrong":"1.0.0"}},
                        "2.0.0":{}
                    }),
                ),
            ),
            (
                "mid",
                fixture(
                    "mid",
                    json!({}),
                    json!({
                        "0.3.0":{"dependencies":{"prod":"^1.0.0", "shared":"1.x || 3.x"}},
                        "0.4.0":{}
                    }),
                ),
            ),
            (
                "shared",
                fixture(
                    "shared",
                    json!({"latest":"4.0.0"}),
                    json!({
                        "1.8.0":{}, "3.0.0":{}, "3.0.1":{"deprecated":"obsolete"}, "3.1.0-beta.1":{}, "4.0.0":{}
                    }),
                ),
            ),
            (
                "@scope/tool",
                fixture(
                    "@scope/tool",
                    json!({"beta":"2.0.0-beta.1"}),
                    json!({
                        "2.0.0-beta.1":{"dependencies":{"shared":"3.x", "dev-leaf":"~1.1.0"}}
                    }),
                ),
            ),
            (
                "dev-leaf",
                fixture(
                    "dev-leaf",
                    json!({}),
                    json!({
                        "1.1.1":{}, "1.2.0":{}
                    }),
                ),
            ),
            (
                "extra",
                fixture(
                    "extra",
                    json!({}),
                    json!({
                        "1.0.0":{}, "2.0.0":{}
                    }),
                ),
            ),
        ]);
        let manifest = json!({
            "dependencies":{"prod":"^1.0.0", "extra":"1.0.0", "external":"file:../sibling"},
            "optionalDependencies":{"extra":"2.0.0","missing":"^1"},
            "devDependencies":{"tool":"npm:@scope/tool@beta","shared":"3.x"}
        });
        let deadline = Instant::now() + BUDGET;
        let (packages, issues) = resolve(
            &manifest,
            "package.json",
            deadline,
            (false, &HashSet::new()),
            &[],
            &Ok(None),
            |name, spec, possible| {
                assert_ne!(name, "external");
                Ok(registry
                    .get(name)
                    .ok_or("no matching version")?
                    .select(spec, deadline, possible)?
                    .into_iter()
                    .map(|(version, release, regions)| Selection {
                        version: version.to_owned(),
                        edges: release.edges(),
                        shrinkwrap: None,
                        regions,
                    })
                    .collect())
            },
        )
        .unwrap();

        let selected: Vec<_> = packages
            .iter()
            .map(|p| {
                assert_eq!(p.extra["dependency_source"], "npm-resolved-ranges");
                assert_eq!(p.ecosystem, "npm");
                (p.name.as_str(), p.version.as_str(), p.scope.as_str())
            })
            .collect();
        assert_eq!(
            selected,
            [
                ("@scope/tool", "2.0.0-beta.1", "likely-dev-only"),
                ("dev-leaf", "1.1.1", "likely-dev-only"),
                ("extra", "2.0.0", "reachable-unknown"),
                ("mid", "0.3.0", "reachable-unknown"),
                ("prod", "1.2.0", "reachable-unknown"),
                ("shared", "3.0.0", "reachable-unknown"),
            ]
        );
        assert_eq!(issues.len(), 3);
        assert!(issues
            .iter()
            .any(|i| i.contains("resolved from ranges, may differ from your install")));
        assert!(issues.iter().any(|i| i.contains("missing")));
        assert!(issues.iter().any(|i| i.contains("external")));
    }

    #[test]
    fn walks_recorded_npm_registry_metadata() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("package.json");
        std::fs::write(&path, r#"{"devDependencies":{"is-odd":"^3"}}"#).unwrap();

        // Relevant versions from the public install-v1 packuments.
        let odd = r#"{
            "name":"is-odd","dist-tags":{"latest":"3.0.1"},"versions":{
                "3.0.0":{"dependencies":{"is-number":"^6.0.0"}},
                "3.0.1":{"dependencies":{"is-number":"^6.0.0"}}
            }
        }"#;
        let number = r#"{
            "name":"is-number","dist-tags":{"latest":"7.0.0"},"versions":{
                "6.0.0":{},"7.0.0":{}
            }
        }"#;
        let mut registry = recorded(&[("is-odd", odd), ("is-number", number)]);
        registry
            .release_flags
            .insert(("is-odd".into(), "3.0.1".into()), Some(false));
        let (packages, issues) = registry.read(&path, root.path()).unwrap();
        let versions: Vec<_> = packages
            .iter()
            .map(|p| (p.name.as_str(), p.version.as_str(), p.scope.as_str()))
            .collect();
        assert_eq!(
            versions,
            [
                ("is-number", "6.0.0", "likely-dev-only"),
                ("is-odd", "3.0.1", "likely-dev-only"),
            ]
        );
        assert_eq!(issues.len(), 1);
        assert!(issues[0].contains("resolved from ranges, may differ from your install"));
    }

    #[test]
    fn ancestor_package_configuration_stops_registry_lookups() {
        let metadata = r#"{"name":"@example/private","versions":{"1.0.0":{}}}"#;
        let mut failures = Vec::new();
        for (file, config, reason) in [
            (
                ".npmrc",
                "@example:registry=https://example.invalid/",
                ".npmrc",
            ),
            (
                "pnpm-workspace.yaml",
                "packages: ['packages/*']",
                "pnpm-workspace.yaml",
            ),
            (".yarnrc", "registry https://example.invalid/", ".yarnrc"),
            (
                ".yarnrc.yml",
                "npmRegistryServer: https://example.invalid/",
                ".yarnrc.yml",
            ),
            (
                "package.json",
                r#"{"workspaces":["packages/*"]}"#,
                "workspace root is outside",
            ),
            (
                "package.json",
                r#"{"packageManager":"pnpm@10.0.0"}"#,
                "package-manager context",
            ),
        ] {
            for (git, above_parent) in [(true, true), (true, false), (false, true)] {
                let repo = tempfile::tempdir().unwrap();
                let root = repo.path();
                let manifest = root.join("packages/app/package.json");
                fs::create_dir_all(manifest.parent().unwrap()).unwrap();
                fs::write(&manifest, r#"{"dependencies":{"@example/private":"^1"}}"#).unwrap();
                if git {
                    fs::write(root.join(".git"), "gitdir: elsewhere").unwrap();
                }
                let config_dir = if above_parent {
                    root.to_path_buf()
                } else {
                    root.join("packages")
                };
                fs::write(config_dir.join(file), config).unwrap();
                // Both an explicit manifest and a folder scan pass this same base to the registry.
                let mut registry = recorded(&[("@example/private", metadata)]);
                let result = registry.read(&manifest, manifest.parent().unwrap());
                if result.is_ok()
                    || !result.unwrap_err().to_string().contains(reason)
                    || registry.lookups != 0
                {
                    failures.push(format!("{file}: git={git}, root_config={above_parent}"));
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn workspace_links_never_select_public_packages() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path();
        let consumer = repo.join("packages/apps/consumer/package.json");
        let local = repo.join("packages/libs/left-pad/package.json");
        for (path, body) in [
            (
                repo.join("package.json"),
                r#"{"private":true,"workspaces":["packages/*/*"]}"#,
            ),
            (
                consumer.clone(),
                r#"{"name":"consumer","dependencies":{"left-pad":"^1.0.0"}}"#,
            ),
            (
                local.clone(),
                r#"{"name":"left-pad","version":"1.0.0","dependencies":{"is-number":"^6"}}"#,
            ),
        ] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, body).unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(repo.join("packages"), repo.join("docs")).unwrap();
        let mut registry = recorded(&[
            ("left-pad", r#"{"name":"left-pad","versions":{"1.3.0":{}}}"#),
            (
                "is-number",
                r#"{"name":"is-number","versions":{"6.0.0":{},"7.0.0":{}}}"#,
            ),
        ]);
        let (packages, issues) = registry.read(&consumer, repo).unwrap();
        assert!(packages.is_empty());
        assert!(issues
            .iter()
            .any(|msg| msg.contains("left-pad") && msg.contains("local package")));
        assert_eq!(registry.lookups, 0);
        let (packages, _) = registry.read(&local, repo).unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "is-number");
        assert_eq!(packages[0].version, "6.0.0");
        assert_eq!(registry.lookups, 1);

        assert!(Registry::default()
            .read(&consumer, consumer.parent().unwrap())
            .unwrap_err()
            .to_string()
            .contains("workspace root is outside"));
        fs::write(
            repo.join("package.json"),
            r#"{"resolutions":{"is-number":"7.0.0"}}"#,
        )
        .unwrap();
        let mut other_manager = recorded(&[(
            "is-number",
            r#"{"name":"is-number","versions":{"6.0.0":{}}}"#,
        )]);
        assert!(other_manager.read(&local, repo).is_err());
        assert_eq!(other_manager.lookups, 0);
        assert!(other_manager.read(&local, local.parent().unwrap()).is_err());
        assert_eq!(other_manager.lookups, 0);
    }

    #[test]
    fn names_member_dependencies_affected_by_workspace_overrides() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path();
        let member = repo.join("packages/app/package.json");
        fs::create_dir_all(member.parent().unwrap()).unwrap();
        fs::write(
            repo.join("package.json"),
            r#"{
            "workspaces":["packages/app"],"overrides":{"arg":"4.1.3","is-number":{"other":"2.0.0"}}
        }"#,
        )
        .unwrap();
        fs::write(
            &member,
            r#"{"name":"app","dependencies":{"arg":"4.1.2","is-number":"6.0.0"}}"#,
        )
        .unwrap();
        let mut registry = recorded(&[
            (
                "arg",
                r#"{"name":"arg","versions":{"4.1.2":{},"4.1.3":{}}}"#,
            ),
            (
                "is-number",
                r#"{"name":"is-number","versions":{"6.0.0":{}}}"#,
            ),
        ]);
        let (packages, issues) = registry.read(&member, repo).unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "is-number");
        assert!(issues
            .iter()
            .any(|msg| msg.contains("\"arg\"") && msg.contains("override may replace")));
        assert_eq!(registry.lookups, 1);
    }

    #[test]
    fn counts_peers_and_regular_entries_against_the_same_cap() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("package.json");
        let entries: serde_json::Map<_, _> = (0..(MAX_INPUT_PACKAGES / 2 + 1))
            .map(|i| (format!("dep-{i}"), json!("1.0.0")))
            .collect();
        fs::write(
            &path,
            json!({"dependencies":entries, "peerDependencies":entries}).to_string(),
        )
        .unwrap();
        let mut registry = Registry::default();
        let failure = registry.read(&path, root.path()).unwrap_err();
        assert!(failure.to_string().contains("over the per-input cap"));
        assert_eq!(registry.lookups, 0);
    }

    #[test]
    fn names_unchecked_peers_and_bundled_edges_in_root_and_registry() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("package.json");
        fs::write(
            &path,
            r#"{
            "dependencies":{"parent":"1.0.0","root-bundle":"^1"},
            "bundledDependencies":["root-bundle"],
            "peerDependencies":{"root-peer":"^1"}
        }"#,
        )
        .unwrap();
        let mut registry = recorded(&[
            (
                "parent",
                r#"{"name":"parent","versions":{"1.0.0":{
                "_hasShrinkwrap":false,
                "dependencies":{"child-bundle":"^1"},
                "optionalDependencies":{"optional-bundle":"^1"},
                "bundleDependencies":true,
                "peerDependencies":{"child-peer":"^1","optional-peer":"^1"},
                "peerDependenciesMeta":{"optional-peer":{"optional":true}}
            }}}"#,
            ),
            (
                "root-bundle",
                r#"{"name":"root-bundle","versions":{"1.0.0":{}}}"#,
            ),
            (
                "child-bundle",
                r#"{"name":"child-bundle","versions":{"1.0.0":{}}}"#,
            ),
            (
                "optional-bundle",
                r#"{"name":"optional-bundle","versions":{"1.0.0":{}}}"#,
            ),
        ]);
        let (packages, issues) = registry.read(&path, root.path()).unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "parent");
        assert_eq!(registry.lookups, 1);
        for expected in [
            r#"bundled npm dependency "root-bundle" in package.json"#,
            r#"required npm peer "root-peer" in package.json"#,
            r#"bundled npm dependency "child-bundle" in "parent@1.0.0""#,
            r#"bundled npm dependency "optional-bundle" in "parent@1.0.0""#,
            r#"required npm peer "child-peer" in "parent@1.0.0""#,
            r#"optional npm peer "optional-peer" in "parent@1.0.0""#,
        ] {
            assert!(
                issues
                    .iter()
                    .any(|issue| issue.contains(expected) && issue.contains("was not checked")),
                "{expected}: {issues:?}"
            );
        }
    }

    #[test]
    fn resolves_exact_pins_with_build_metadata() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("package.json");
        fs::write(&path, r#"{"dependencies":{"widget":"1.2.3+ci.7","widget-beta":"npm:widget@1.2.3-beta.1+ci.7"}}"#).unwrap();
        let mut registry = recorded(&[(
            "widget",
            r#"{
            "name":"widget","dist-tags":{"latest":"2.0.0"},
            "versions":{"1.2.3":{},"1.2.3-beta.1":{},"2.0.0":{}}
        }"#,
        )]);
        let (packages, issues) = registry.read(&path, root.path()).unwrap();
        let selected: Vec<_> = packages.iter().map(|p| p.version.as_str()).collect();
        assert_eq!(selected, ["1.2.3", "1.2.3-beta.1"]);
        assert_eq!(issues.len(), 1);
    }

    #[test]
    fn leaves_children_of_published_shrinkwraps_unchecked() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("package.json");
        let cases = [
            (
                "regular and optional",
                "parent",
                "^1",
                Some(json!(true)),
                None,
                Some(SHRINKWRAPPED),
            ),
            (
                "exact",
                "parent",
                "1.0.0",
                Some(json!(true)),
                None,
                Some(SHRINKWRAPPED),
            ),
            (
                "dist-tag",
                "parent",
                "stable",
                Some(json!(true)),
                None,
                Some(SHRINKWRAPPED),
            ),
            (
                "npm alias",
                "parent",
                "npm:parent@^1",
                Some(json!(true)),
                None,
                Some(SHRINKWRAPPED),
            ),
            (
                "scoped npm alias",
                "@scope/parent",
                "npm:@scope/parent@1.0.0",
                Some(json!(true)),
                None,
                Some(SHRINKWRAPPED),
            ),
            (
                "build metadata pin",
                "parent",
                "1.0.0+ci",
                Some(json!(true)),
                None,
                Some(SHRINKWRAPPED),
            ),
            (
                "unknown packument",
                "parent",
                "^1",
                None,
                None,
                Some(UNKNOWN_SHRINKWRAP),
            ),
            (
                "full metadata true",
                "parent",
                "^1",
                None,
                Some(true),
                Some(SHRINKWRAPPED),
            ),
            (
                "full metadata false",
                "parent",
                "^1",
                None,
                Some(false),
                None,
            ),
            (
                "malformed flag",
                "parent",
                "^1",
                Some(json!("false")),
                Some(false),
                Some(UNKNOWN_SHRINKWRAP),
            ),
            (
                "null flag",
                "parent",
                "^1",
                Some(Value::Null),
                None,
                Some(UNKNOWN_SHRINKWRAP),
            ),
            (
                "selected version false",
                "parent",
                "^1",
                Some(json!(false)),
                Some(true),
                None,
            ),
        ];
        for (case, name, spec, flag, fallback, gap) in cases {
            let declared = if spec.starts_with("npm:") {
                "alias"
            } else {
                name
            };
            fs::write(&path, json!({"dependencies":{(declared):spec}}).to_string()).unwrap();
            let mut release = json!({
                "dependencies":{"child":"^1", "optional-child":"1.2.0"},
                "optionalDependencies":{"optional-child":"^1"}
            });
            if let Some(flag) = flag {
                release["_hasShrinkwrap"] = flag;
            }
            let parent = json!({
                "name":name,"dist-tags":{"latest":"2.0.0","stable":"1.0.0"},
                "versions":{"1.0.0":release,"2.0.0":{"_hasShrinkwrap":true}}
            })
            .to_string();
            let mut registry = recorded(&[
                (name, &parent),
                (
                    "child",
                    r#"{"name":"child","dist-tags":{"latest":"1.9.0"},"versions":{"1.2.0":{},"1.9.0":{}}}"#,
                ),
                (
                    "optional-child",
                    r#"{"name":"optional-child","versions":{"1.2.0":{},"1.9.0":{}}}"#,
                ),
            ]);
            registry
                .release_flags
                .insert((name.into(), "1.0.0".into()), fallback);
            let (packages, issues) = registry.read(&path, root.path()).unwrap();
            let mut expected = vec![(name, "1.0.0")];
            if gap.is_none() {
                expected.extend([("child", "1.9.0"), ("optional-child", "1.9.0")]);
            }
            expected.sort_unstable();
            let selected: Vec<_> = packages
                .iter()
                .map(|p| (p.name.as_str(), p.version.as_str()))
                .collect();
            assert_eq!(selected, expected, "{case}");
            assert_eq!(registry.lookups, expected.len(), "{case}");
            if let Some(reason) = gap {
                for child in ["child", "optional-child"] {
                    let entry = format!(r#""{child}" in "{name}@1.0.0" was not checked"#);
                    assert!(
                        issues
                            .iter()
                            .any(|issue| issue.contains(&entry) && issue.contains(reason)),
                        "{case}: {issues:?}"
                    );
                }
            } else {
                assert_eq!(issues.len(), 1, "{case}: {issues:?}");
            }
        }
    }

    #[test]
    fn intersects_comparators_within_each_npm_range_clause() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("package.json");
        let cases = [
            (">=2.0.0 <2.0.0 || 1.x", true, Some("1.5.0")),
            (">= 2.0.0 < 2.0.0 || 1.x", false, Some("1.5.0")),
            ("<2.0.0 >=2.0.0 || 1.x", true, Some("1.5.0")),
            ("1.x||>=2.0.0\t<2.0.0", true, Some("1.5.0")),
            (">=2.0.0 <=1.5.0 || 1.x", false, Some("1.5.0")),
            ("=2.0.0 =3.0.0 || 1.x", true, Some("1.5.0")),
            ("2.x 3.x || 1.X", true, Some("1.5.0")),
            ("^2.0.0 ~3.0 || 1.x", true, Some("1.5.0")),
            ("3 - 2 || 1.x", true, Some("1.5.0")),
            (">2 <=2 || <=1.5", true, Some("1.5.0")),
            (
                "npm:item@>=2.0.0-beta.1 <2.0.0 || >3 <3",
                true,
                Some("2.0.0-beta.3"),
            ),
            (">=1.5.0 <=1.5.0", true, Some("1.5.0")),
            ("1.x ||", false, Some("3.0.0")),
            ("1.x", true, Some("1.5.0")),
            ("1.x.*", false, Some("1.5.0")),
            ("^1.x.0", true, Some("1.5.0")),
            ("~1.x.0", false, Some("1.5.0")),
            ("1.x.0 - 1", true, Some("1.5.0")),
            ("1 - 1.x.0", true, Some("1.5.0")),
            ("1.x.0", true, None),
            (">=1.x.0", false, None),
            ("*.1.0", true, None),
            ("1.x.0 || 1.x", false, None),
            (">=2.0.0 <=1.5.0", true, None),
            ("1.x garbage", false, None),
            (">=2.0.0, <2.0.0 || 1.x", true, None),
        ];
        let mut registry = recorded(&[(
            "item",
            r#"{"name":"item","versions":{
            "1.5.0":{},"2.0.0-beta.3":{},"2.0.0":{},"3.0.0":{}
        }}"#,
        )]);
        for (spec, tagged, expected) in cases {
            let tags = &mut registry
                .cache
                .get_mut("item")
                .unwrap()
                .as_mut()
                .unwrap()
                .tags;
            tags.clear();
            if tagged {
                tags.insert("latest".into(), "3.0.0".into());
            }
            fs::write(&path, json!({"dependencies":{"item":spec}}).to_string()).unwrap();
            let (packages, issues) = registry.read(&path, root.path()).unwrap();
            let selected: Vec<_> = packages.iter().map(|p| p.version.as_str()).collect();
            assert_eq!(selected, expected.into_iter().collect::<Vec<_>>(), "{spec}");
            if expected.is_none() {
                assert!(
                    issues
                        .iter()
                        .any(|issue| issue.contains(r#"dependency "item" was not checked"#)),
                    "{spec}: {issues:?}"
                );
            } else {
                assert_eq!(issues.len(), 1, "{spec}: {issues:?}");
            }
        }
    }

    #[test]
    fn archive_check_requires_a_complete_package_and_ignores_nested_shrinkwraps() {
        for (path, expected) in [
            ("package/package.json", false),
            ("package/test/npm-shrinkwrap.json", false),
            ("package/npm-shrinkwrap.json", true),
            ("legacy-package/npm-shrinkwrap.json", true),
            ("package/NPM-SHRINKWRAP.JSON", true),
            ("npm-shrinkwrap.json", true),
        ] {
            let mut archive = tar::Builder::new(Vec::new());
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o644);
            header.set_size(2);
            archive.append_data(&mut header, path, &b"{}"[..]).unwrap();
            let bytes = archive.into_inner().unwrap();
            assert_eq!(archive_shrinkwrap(&bytes), Some(expected), "{path}");
            assert_eq!(
                archive_shrinkwrap(&bytes[..bytes.len() - 512]),
                None,
                "{path}"
            );
        }
        assert_eq!(archive_shrinkwrap(&[0; 1024]), None);
    }

    #[test]
    fn expired_scan_keeps_warm_registry_ranges_unchecked() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("package.json");
        fs::write(&path, r#"{"dependencies":{"is-number":"^6"}}"#).unwrap();
        let mut registry = recorded(&[(
            "is-number",
            r#"{
            "name":"is-number","dist-tags":{"latest":"7.0.0"},
            "versions":{"6.0.0":{},"7.0.0":{}}
        }"#,
        )]);
        let (packages, _) = registry.read(&path, root.path()).unwrap();
        assert_eq!(packages[0].version, "6.0.0");

        registry.deadline = Some(Instant::now());
        let (packages, issues) = registry.read(&path, root.path()).unwrap();
        assert!(packages.is_empty());
        assert!(issues
            .iter()
            .any(|issue| issue.contains("is-number") && issue.contains("time limit")));
    }

    #[test]
    fn detects_locks_and_keeps_offline_manifest_coverage_unknown() {
        use crate::domain::InventoryOptions;

        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("package.json"),
            r#"{"dependencies":{"example":"^1.0.0"}}"#,
        )
        .unwrap();
        let mut options = InventoryOptions {
            roots: vec![root.path().to_path_buf()],
            ..Default::default()
        };
        let offline = super::super::collect_for_scan(&options, &mut Default::default()).unwrap();
        assert_eq!(offline["status"], "unknown");
        assert_eq!(offline["packages"], json!([]));
        assert!(offline["errors"][0]
            .as_str()
            .unwrap()
            .contains("package-lock.json"));

        std::fs::write(
            root.path().join("package-lock.json"),
            r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"example":"^1.0.0"}},"node_modules/example":{"version":"1.0.1"}}}"#,
        ).unwrap();
        options.maven_central = true;
        let locked = super::super::collect_for_scan(&options, &mut Default::default()).unwrap();
        assert_eq!(locked["status"], "complete");
        assert_eq!(locked["packages"].as_array().unwrap().len(), 1);
        assert_eq!(locked["packages"][0]["version"], "1.0.1");
        assert!(locked["packages"][0].get("dependency_source").is_none());
    }

    #[test]
    fn npm_lock_precedence_uses_only_selected_files() {
        use crate::domain::InventoryOptions;

        const LOCK: &str = "pkg/package-lock.json";
        const WRAP: &str = "pkg/npm-shrinkwrap.json";
        const MANIFEST: &str = "pkg/package.json";
        #[rustfmt::skip]
        let cases: &[(&str, &[&str], Option<&str>)] = &[
            ("", &[], Some("1.2.0")),
            ("", &[WRAP], Some("1.9.0")),
            ("", &[LOCK], Some("1.2.0")),
            ("", &[WRAP, LOCK], None),
            ("", &[MANIFEST], Some("1.2.0")),
            ("", &[MANIFEST, WRAP], Some("1.9.0")),
            ("", &[MANIFEST, LOCK], Some("1.2.0")),
            ("", &[MANIFEST, WRAP, LOCK], None),
            ("", &["pkg"], None),
            ("pkg", &[WRAP], Some("1.9.0")),
            (LOCK, &[], None),
            (LOCK, &[WRAP], Some("1.9.0")),
            (LOCK, &[LOCK], None),
            (WRAP, &[WRAP], None),
        ];
        let mut failures = Vec::new();
        for (scan_root, excluded, expected) in cases {
            let repo = tempfile::tempdir().unwrap();
            let root = repo.path();
            fs::create_dir(root.join("pkg")).unwrap();
            fs::write(root.join(MANIFEST), r#"{"dependencies":{"example":"^1"}}"#).unwrap();
            for (file, version) in [(WRAP, "1.2.0"), (LOCK, "1.9.0")] {
                fs::write(
                    root.join(file),
                    json!({"lockfileVersion":3,
                    "packages":{"node_modules/example":{"version":version}}})
                    .to_string(),
                )
                .unwrap();
            }
            let options = InventoryOptions {
                roots: vec![root.join(scan_root)],
                exclude: excluded.iter().map(|path| root.join(path)).collect(),
                ..Default::default()
            };
            let result = super::super::collect_for_scan(&options, &mut Default::default()).unwrap();
            let packages = result["packages"].as_array().unwrap();
            let ok = if let Some(expected) = expected {
                result["status"] == "complete"
                    && packages.len() == 1
                    && packages[0]["version"] == *expected
            } else {
                result["status"] == "unknown"
                    && packages.is_empty()
                    && !result["errors"].as_array().unwrap().is_empty()
            };
            if !ok {
                failures.push(format!("{scan_root:?} exclude {excluded:?}: {result:?}"));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn project_shrinkwrap_is_authoritative_over_package_lock() {
        use crate::domain::InventoryOptions;

        let root = tempfile::tempdir().unwrap();
        let manifest = root.path().join("package.json");
        let package_lock = root.path().join("package-lock.json");
        let shrinkwrap = root.path().join("npm-shrinkwrap.json");
        fs::write(manifest, r#"{"dependencies":{"example":"^1"}}"#).unwrap();
        fs::write(&package_lock, r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"example":"^1"}},"node_modules/example":{"version":"1.9.0"}}}"#).unwrap();
        let mut options = InventoryOptions {
            roots: vec![root.path().to_path_buf()],
            maven_central: true,
            ..Default::default()
        };
        for (wrapped, pinned) in [
            (
                r#"{"lockfileVersion":1,"dependencies":{"example":{"version":"1.2.0"}}}"#,
                true,
            ),
            (
                r#"{"lockfileVersion":2,"packages":{"node_modules/example":{"version":"1.2.0"}},"dependencies":{"example":{"version":"1.9.0"}}}"#,
                true,
            ),
            (
                r#"{"lockfileVersion":3,"packages":{"node_modules/example":{"version":"1.2.0"}}}"#,
                true,
            ),
            (
                r#"{"lockfileVersion":4,"packages":{"node_modules/example":{"version":"1.2.0"}}}"#,
                false,
            ),
            (
                r#"{"lockfileVersion":3,"dependencies":{"example":{"version":"1.9.0"}}}"#,
                false,
            ),
            (r#"{"lockfileVersion":3,"packages":{}}"#, false),
            (
                r#"{"lockfileVersion":3,"packages":{"node_modules/example":{"version":"^1"}}}"#,
                false,
            ),
            ("", false),
            ("{invalid", false),
        ] {
            fs::write(&shrinkwrap, wrapped).unwrap();
            let result = super::super::collect_for_scan(&options, &mut Default::default()).unwrap();
            if pinned {
                assert_eq!(result["status"], "complete", "{wrapped}");
                assert_eq!(result["packages"].as_array().unwrap().len(), 1, "{wrapped}");
                assert_eq!(result["packages"][0]["version"], "1.2.0", "{wrapped}");
            } else {
                assert_eq!(result["status"], "unknown", "{wrapped}");
                assert_eq!(result["packages"], json!([]), "{wrapped}");
                assert!(
                    result["errors"].to_string().contains("npm-shrinkwrap.json"),
                    "{wrapped}"
                );
            }
        }
        options.roots = vec![package_lock];
        let result = super::super::collect_for_scan(&options, &mut Default::default()).unwrap();
        assert_eq!(result["status"], "unknown");
        assert_eq!(result["packages"], json!([]));
        assert!(result["errors"]
            .to_string()
            .contains("npm-shrinkwrap.json takes precedence"));
    }
}
