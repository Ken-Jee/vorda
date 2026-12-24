//! Maven `pom.xml`: the dependencies a project declares, with versions resolved from its own
//! properties and dependency management and from parent POMs inside the project. Offline, a
//! version set by a parent or BOM outside the project is reported as not checked, and so are the
//! transitive dependencies Maven adds. Online scans download those POMs from Maven Central
//! (`central.rs`) and resolve the transitive dependencies as Maven 3 does.

use super::error;
use crate::Result;
use quick_xml::events::Event;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Parent POMs followed before giving up (Maven itself has no limit).
const MAX_PARENTS: usize = 16;
/// Most elements in one pom.xml. Each is held in memory until the file is read; the largest real
/// ones hold tens of thousands.
const MAX_ELEMENTS: usize = 1_000_000;
/// Property references expanded inside one value, and the longest value expansion may build.
const MAX_EXPANSIONS: usize = 32;
const MAX_EXPANDED: usize = 1024;
/// Imported BOMs read inside one another before giving up.
const MAX_IMPORT_DEPTH: usize = 4;

#[derive(Default)]
struct Element {
    name: String,
    text: String,
    children: Vec<Element>,
}

impl Element {
    fn child(&self, name: &str) -> Option<&Element> {
        self.children.iter().find(|c| c.name == name)
    }
    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> {
        self.children.iter().filter(move |c| c.name == name)
    }
    fn value(&self, name: &str) -> Option<&str> {
        self.child(name)
            .map(|c| c.text.trim())
            .filter(|t| !t.is_empty())
    }
}

fn tree(text: &str) -> Result<Element> {
    let mut reader = quick_xml::Reader::from_str(text);
    let mut stack = vec![Element::default()];
    let mut elements = 0;
    loop {
        if elements > MAX_ELEMENTS {
            return Err(error(format!("File-level: pom.xml holds over {MAX_ELEMENTS} elements, too many to read safely; none of its packages were checked; coverage is unknown")));
        }
        match reader.read_event().map_err(error)? {
            Event::Start(e) => {
                elements += 1;
                if stack.len() > 64 {
                    return Err(error("pom.xml is nested too deeply to read safely"));
                }
                stack.push(Element {
                    name: e.local_name().into_inner().to_string(),
                    ..Element::default()
                });
            }
            Event::Empty(e) => {
                elements += 1;
                let name = e.local_name().into_inner().to_string();
                if let Some(top) = stack.last_mut() {
                    top.children.push(Element {
                        name,
                        ..Element::default()
                    });
                }
            }
            Event::End(_) => {
                let done = stack.pop().filter(|_| !stack.is_empty());
                match (done, stack.last_mut()) {
                    (Some(done), Some(top)) => top.children.push(done),
                    _ => return Err(error("pom.xml has an unmatched closing tag")),
                }
            }
            Event::Text(t) => {
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&t.xml10_content());
                }
            }
            Event::CData(t) => {
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&t.into_inner());
                }
            }
            Event::GeneralRef(r) => {
                let c = match r.resolve_char_ref().map_err(error)? {
                    Some(c) => c.to_string(),
                    None => quick_xml::escape::resolve_predefined_entity(r.as_ref())
                        .ok_or_else(|| error("pom.xml uses an entity Vorda does not expand"))?
                        .to_string(),
                };
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&c);
                }
            }
            Event::DocType(_) => return Err(error("document types in pom.xml are unsupported")),
            Event::Eof => break,
            _ => {}
        }
    }
    let mut root = stack
        .pop()
        .filter(|_| stack.is_empty())
        .ok_or_else(|| error("pom.xml ends inside an element"))?;
    match root.children.pop() {
        Some(project) if project.name == "project" && root.children.is_empty() => Ok(project),
        _ => Err(error("pom.xml has no single <project> element")),
    }
}

struct Dep {
    group: String,
    artifact: String,
    version: Option<String>,
    scope: Option<String>,
    /// `type:classifier`, which Maven's dependency management keys on with groupId and artifactId.
    kind: String,
    optional: bool,
    /// `groupId`, `artifactId` pairs left out of this dependency's own dependencies (`*` matches
    /// any, and a missing one matches none).
    exclusions: Vec<(String, String)>,
}

fn deps(list: Option<&Element>) -> Vec<Dep> {
    list.map(|l| {
        l.all("dependency")
            .map(|d| Dep {
                group: d.value("groupId").unwrap_or("").into(),
                artifact: d.value("artifactId").unwrap_or("").into(),
                version: d.value("version").map(Into::into),
                scope: d.value("scope").map(Into::into),
                kind: format!(
                    "{}:{}",
                    d.value("type").unwrap_or("jar"),
                    d.value("classifier").unwrap_or("")
                ),
                optional: d.value("optional") == Some("true"),
                exclusions: d
                    .child("exclusions")
                    .map(|e| {
                        e.all("exclusion")
                            .map(|x| {
                                (
                                    x.value("groupId").unwrap_or("").into(),
                                    x.value("artifactId").unwrap_or("").into(),
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
            })
            .collect()
    })
    .unwrap_or_default()
}

/// One POM of the chain: the file itself first, then each parent found inside the project.
struct Model {
    group: Option<String>,
    artifact: Option<String>,
    version: Option<String>,
    parent: Option<(String, String, String, Option<String>)>,
    properties: BTreeMap<String, String>,
    managed: Vec<Dep>,
    dependencies: Vec<Dep>,
    profiles: bool,
    /// Profiles Vorda cannot decide while Maven reads this POM as a dependency: whether one adds
    /// dependencies or management, and the properties they set.
    activated: (bool, Vec<String>),
    /// What the profiles that are on then add: dependencies, management and properties.
    on: (Vec<Dep>, Vec<Dep>, BTreeMap<String, String>),
    /// `<distributionManagement><relocation>`: Maven uses other coordinates instead.
    relocated: bool,
}

/// Whether a profile is on while Maven reads a POM as a dependency: `Some(false)` for a property
/// condition (no such property is set then), `Some(true)` for a `!property` one, and `None` for a
/// JDK, OS, file or other condition Vorda cannot decide, a system or environment property
/// included. Every condition must hold.
fn activation(a: &Element) -> Option<bool> {
    const SYSTEM: [&str; 8] = [
        "java.", "os.", "env.", "user.", "file.", "line.", "path.", "maven.",
    ];
    let mut on = Some(true);
    for c in a.children.iter().filter(|c| c.name != "activeByDefault") {
        let state = match (c.name.as_str(), c.value("name")) {
            (_, Some(n))
                if SYSTEM
                    .iter()
                    .any(|p| n.trim_start_matches('!').starts_with(p)) =>
            {
                None
            }
            ("property", name) => Some(
                name.is_some_and(|n| n.starts_with('!'))
                    || c.value("value").is_some_and(|v| v.starts_with('!')),
            ),
            _ => None,
        };
        on = match (on, state) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (None, _) | (_, None) => None,
            _ => Some(true),
        };
    }
    on
}

/// The profiles of a dependency's POM that are on and those Vorda cannot decide. A profile with
/// no `<activation>` needs `-P` and is off; `activeByDefault` ones are on only while no other is.
fn dependency_profiles(project: &Element) -> (Vec<&Element>, Vec<&Element>) {
    let (mut on, mut unknown, mut default) = (Vec::new(), Vec::new(), Vec::new());
    for p in project
        .child("profiles")
        .iter()
        .flat_map(|ps| ps.all("profile"))
    {
        let Some(a) = p.child("activation") else {
            continue;
        };
        let conditions = a.children.iter().any(|c| c.name != "activeByDefault");
        match activation(a) {
            Some(true) if conditions => on.push(p),
            None => unknown.push(p),
            _ => {}
        }
        if a.value("activeByDefault") == Some("true") {
            default.push(p);
        }
    }
    match (on.is_empty(), unknown.is_empty()) {
        (true, true) => on = default,
        (true, false) => unknown.extend(default),
        _ => {}
    }
    (on, unknown)
}

fn model(project: &Element) -> Model {
    let profiles = dependency_profiles(project);
    let parent = project.child("parent").map(|p| {
        let relative = match p.child("relativePath") {
            Some(r) => Some(r.text.trim().to_string()).filter(|t| !t.is_empty()),
            None => Some("../pom.xml".into()),
        };
        (
            p.value("groupId").unwrap_or("").to_string(),
            p.value("artifactId").unwrap_or("").to_string(),
            p.value("version").unwrap_or("").to_string(),
            relative,
        )
    });
    let changes = |e: &Element| {
        e.child("properties")
            .is_some_and(|p| !p.children.is_empty())
            || e.child("dependencies")
                .is_some_and(|d| !d.children.is_empty())
            || e.child("dependencyManagement").is_some()
            || e.child("parent").is_some()
    };
    Model {
        group: project.value("groupId").map(Into::into),
        artifact: project.value("artifactId").map(Into::into),
        version: project.value("version").map(Into::into),
        parent,
        properties: project
            .child("properties")
            .map(|p| {
                p.children
                    .iter()
                    .map(|c| (c.name.clone(), c.text.trim().to_string()))
                    .collect()
            })
            .unwrap_or_default(),
        managed: deps(
            project
                .child("dependencyManagement")
                .and_then(|m| m.child("dependencies")),
        ),
        dependencies: deps(project.child("dependencies")),
        profiles: project
            .child("profiles")
            .is_some_and(|ps| ps.all("profile").any(changes)),
        activated: {
            let unknown = &profiles.1;
            (
                unknown.iter().any(|p| {
                    p.child("dependencies")
                        .is_some_and(|d| !d.children.is_empty())
                        || p.child("dependencyManagement").is_some()
                        || p.child("parent").is_some()
                }),
                unknown
                    .iter()
                    .filter_map(|p| p.child("properties"))
                    .flat_map(|p| p.children.iter().map(|c| c.name.clone()))
                    .collect(),
            )
        },
        on: {
            let on = &profiles.0;
            (
                on.iter()
                    .flat_map(|p| deps(p.child("dependencies")))
                    .collect(),
                on.iter()
                    .flat_map(|p| {
                        deps(
                            p.child("dependencyManagement")
                                .and_then(|m| m.child("dependencies")),
                        )
                    })
                    .collect(),
                on.iter()
                    .filter_map(|p| p.child("properties"))
                    .flat_map(|p| &p.children)
                    .map(|c| (c.name.clone(), c.text.trim().to_string()))
                    .collect(),
            )
        },
        relocated: project
            .child("distributionManagement")
            .is_some_and(|d| d.child("relocation").is_some()),
    }
}

/// Reads a parent POM by path; `None` when it is outside the project, missing or unreadable.
pub(super) type Reader<'a> = &'a dyn Fn(&Path) -> Option<String>;
/// Downloads the POM of `groupId`, `artifactId`, `version` (online scans only), or says why not.
pub(super) type Remote<'a> = &'a dyn Fn(&str, &str, &str) -> std::result::Result<String, String>;
/// Dependencies as (name, version, test-only), and the issues that leave coverage partial.
type Report = (Vec<(String, String, bool)>, Vec<String>);
/// A parent or BOM Vorda could not read: its coordinates, and why when a download was tried.
type Missing = (String, Option<String>);

fn names(m: &Model, group: &str, artifact: &str, version: &str) -> bool {
    m.group
        .as_deref()
        .or(m.parent.as_ref().map(|p| p.0.as_str()))
        == Some(group)
        && m.artifact.as_deref() == Some(artifact)
        && m.version
            .as_deref()
            .or(m.parent.as_ref().map(|p| p.2.as_str()))
            == Some(version)
}

/// Downloads `group:artifact:version` and checks that the POM names itself that way.
fn downloaded(
    fetch: Remote,
    group: &str,
    artifact: &str,
    version: &str,
) -> std::result::Result<Model, String> {
    let m = model(&tree(&fetch(group, artifact, version)?).map_err(|e| e.to_string())?);
    if !names(&m, group, artifact, version) {
        Err("the downloaded POM names other coordinates".into())
    } else if m.relocated {
        Err("its POM moves it to other coordinates, which Vorda does not follow".into())
    } else {
        Ok(m)
    }
}

/// `first` and its parents: inside the project through `relativePath` while `here` is set, then
/// (online) from Maven Central. Stops at the first parent it cannot read.
fn chain(
    first: Model,
    mut here: Option<PathBuf>,
    read: Reader,
    remote: Option<Remote>,
) -> Result<(Vec<Model>, Option<Missing>)> {
    let mut chain = vec![first];
    while let Some((group, artifact, version, relative)) =
        chain.last().and_then(|m| m.parent.clone())
    {
        let local = here.as_deref().zip(relative).and_then(|(here, relative)| {
            let mut file: PathBuf = here.parent()?.join(relative);
            if !file.to_string_lossy().ends_with(".xml") {
                file = file.join("pom.xml");
            }
            let parent = model(&tree(&read(&file)?).ok()?);
            names(&parent, &group, &artifact, &version).then_some((Some(file), parent))
        });
        let found = match (local, remote) {
            (Some(found), _) => Ok(found),
            (None, Some(fetch)) => downloaded(fetch, &group, &artifact, &version)
                .map(|parent| (None, parent))
                .map_err(Some),
            (None, None) => Err(None),
        };
        match found {
            Ok(_) if chain.len() > MAX_PARENTS => {
                return Err(error(format!(
                    "pom.xml has more than {MAX_PARENTS} parent POMs"
                )))
            }
            Ok((file, parent)) => {
                here = file;
                chain.push(parent);
            }
            Err(why) => return Ok((chain, Some((format!("{group}:{artifact}:{version}"), why)))),
        }
    }
    Ok((chain, None))
}

/// The properties `${...}` reads in a POM chain, as Maven sets them.
fn properties(chain: &[Model]) -> BTreeMap<String, String> {
    let child = &chain[0];
    let mut properties = BTreeMap::new();
    for m in chain.iter().rev() {
        properties.extend(m.properties.clone());
    }
    let own_version = chain.iter().find_map(|m| m.version.clone()).or_else(|| {
        chain
            .last()
            .and_then(|m| m.parent.as_ref())
            .map(|p| p.2.clone())
    });
    let own_group = chain.iter().find_map(|m| m.group.clone()).or_else(|| {
        chain
            .last()
            .and_then(|m| m.parent.as_ref())
            .map(|p| p.0.clone())
    });
    let parent = child.parent.as_ref();
    // Maven reads the unprefixed `version` and `groupId` after the POM's own properties.
    for (key, value) in [
        ("version", own_version.clone()),
        ("groupId", own_group.clone()),
    ] {
        if let Some(value) = value {
            properties.entry(key.into()).or_insert(value);
        }
    }
    for (key, value) in [
        ("project.version", own_version.clone()),
        ("pom.version", own_version),
        ("project.groupId", own_group.clone()),
        ("pom.groupId", own_group),
        ("project.artifactId", child.artifact.clone()),
        ("project.parent.version", parent.map(|p| p.2.clone())),
        ("project.parent.groupId", parent.map(|p| p.0.clone())),
    ] {
        if let Some(value) = value {
            properties.insert(key.into(), value);
        }
    }
    properties
}

/// Why a value cannot be expanded: a property the project never sets, or a result too long.
fn expand_why(
    properties: &BTreeMap<String, String>,
    value: &str,
) -> std::result::Result<String, &'static str> {
    const UNSET: &str = "uses a property not set in this project";
    let mut value = value.to_string();
    for _ in 0..MAX_EXPANSIONS {
        let Some(start) = value.find("${") else {
            return Ok(value);
        };
        let end = start + value[start..].find('}').ok_or(UNSET)?;
        let replacement = properties.get(&value[start + 2..end]).ok_or(UNSET)?;
        // Checked before copying, so a huge property costs nothing per reference.
        if value.len() - (end + 1 - start) + replacement.len() > MAX_EXPANDED {
            return Err("expands to more than 1,024 bytes");
        }
        value.replace_range(start..=end, replacement);
    }
    Err("uses properties nested too deeply")
}

/// Exclusions with their properties expanded; one Vorda cannot expand matches nothing.
fn expanded(
    properties: &BTreeMap<String, String>,
    list: &[(String, String)],
) -> Vec<(String, String)> {
    let expand = |v: &String| expand_why(properties, v).unwrap_or_else(|_| v.clone());
    list.iter().map(|(g, a)| (expand(g), expand(a))).collect()
}

/// Maven's model builder adds managed exclusions only to a dependency that declares none.
fn merged(
    declared: Vec<(String, String)>,
    managed: Vec<(String, String)>,
) -> Vec<(String, String)> {
    if declared.is_empty() {
        managed
    } else {
        declared
    }
}

/// A managed version, already expanded where it was declared, and its scope.
#[derive(Clone)]
struct Managed {
    version: Option<(String, std::result::Result<String, &'static str>)>,
    scope: Option<String>,
    exclusions: Vec<(String, String)>,
}

enum Import {
    Pending(String, String, String),
    Read(Box<Management>),
    Missing(Missing),
}

/// Dependency management as Maven merges it: what the chain declares (nearest POM first), then
/// the parent Vorda could not read, then each imported BOM in order, read only when needed.
struct Management {
    declared: BTreeMap<String, Managed>,
    outside: Option<Missing>,
    imports: Vec<Import>,
    depth: usize,
}

impl Management {
    fn new(chain: &[Model], outside: Option<Missing>, depth: usize) -> Self {
        let properties = properties(chain);
        let expand = |v: &str| expand_why(&properties, v).ok();
        let (mut declared, mut imports) = (BTreeMap::new(), Vec::new());
        for d in chain.iter().flat_map(|m| &m.managed) {
            let coordinates = (expand(&d.group), expand(&d.artifact));
            if d.scope.as_deref() == Some("import") {
                let raw = format!(
                    "{}:{}:{}",
                    d.group,
                    d.artifact,
                    d.version.as_deref().unwrap_or("")
                );
                imports.push(match (coordinates, d.version.as_deref().and_then(expand)) {
                    ((Some(g), Some(a)), Some(v)) => Import::Pending(g, a, v),
                    _ => Import::Missing((
                        raw,
                        Some("its coordinates use a property Vorda cannot resolve".into()),
                    )),
                });
                continue;
            }
            let (Some(group), Some(artifact)) = coordinates else {
                continue;
            };
            declared
                .entry(format!("{group}:{artifact}:{}", d.kind))
                .or_insert_with(|| Managed {
                    version: d
                        .version
                        .as_ref()
                        .map(|v| (v.clone(), expand_why(&properties, v))),
                    scope: d.scope.clone(),
                    exclusions: expanded(&properties, &d.exclusions),
                });
        }
        Management {
            declared,
            outside,
            imports,
            depth,
        }
    }

    /// The managed entry for `key`, or the parent or BOM that could have set it but was not read.
    /// Without `download`, BOMs not yet read are passed over.
    fn find(
        &mut self,
        key: &str,
        read: Reader,
        remote: Option<Remote>,
        download: bool,
    ) -> std::result::Result<Option<Managed>, Missing> {
        if let Some(m) = self.declared.get(key) {
            return Ok(Some(m.clone()));
        }
        if let Some(missing) = &self.outside {
            return Err(missing.clone());
        }
        for import in &mut self.imports {
            if !download && matches!(import, Import::Pending(..)) {
                continue;
            }
            if let Import::Pending(g, a, v) = import {
                let gav = format!("{g}:{a}:{v}");
                *import = match remote {
                    None => Import::Missing((gav, None)),
                    Some(_) if self.depth >= MAX_IMPORT_DEPTH => Import::Missing((
                        gav,
                        Some(format!(
                            "BOMs import each other more than {MAX_IMPORT_DEPTH} deep"
                        )),
                    )),
                    Some(fetch) => match downloaded(fetch, g, a, v) {
                        Err(why) => Import::Missing((gav, Some(why))),
                        Ok(bom) => match chain(bom, None, read, remote) {
                            Ok((chain, outside)) => Import::Read(Box::new(Management::new(
                                &chain,
                                outside,
                                self.depth + 1,
                            ))),
                            Err(e) => Import::Missing((gav, Some(e.to_string()))),
                        },
                    },
                };
            }
            match import {
                Import::Read(bom) => match bom.find(key, read, remote, download) {
                    Ok(None) => continue,
                    found => return found,
                },
                Import::Missing(missing) => return Err(missing.clone()),
                Import::Pending(..) => unreachable!("set above"),
            }
        }
        Ok(None)
    }
}

/// The dependencies of `path`. `read` opens parent POMs and `.mvn/maven.config`; a parent it
/// cannot open counts as outside the project. With `remote` (online scans), parents outside the
/// project and imported BOMs are downloaded instead, and so are the POMs of every dependency, to
/// list the transitive ones after the direct ones.
pub(super) fn report(
    path: &Path,
    text: &str,
    read: Reader,
    remote: Option<Remote>,
) -> Result<Report> {
    let (chain, outside) = chain(model(&tree(text)?), Some(path.to_path_buf()), read, remote)?;
    let mut issues = Vec::new();
    let properties = properties(&chain);
    let expand = |value: &str| expand_why(&properties, value).ok();
    let mut management = Management::new(&chain, outside.clone(), 0);
    match &outside {
        Some((gav, None)) => issues.push(format!("Coverage: parent POM {gav} is not inside the scanned project (or could not be read), so the dependencies and versions it sets are not checked")),
        Some((gav, Some(why))) => issues.push(format!("Coverage: parent POM {gav} is not inside the scanned project and could not be downloaded from Maven Central ({why}), so the dependencies and versions it sets are not checked")),
        None => {}
    }
    // Maven's `.mvn/maven.config` in this folder or one above can set properties with -D.
    let config = path
        .ancestors()
        .skip(1)
        .find_map(|dir| read(&dir.join(".mvn/maven.config")));
    if config.is_some_and(|text| text.contains("-D") || text.contains("--define")) {
        issues.push("Coverage: .mvn/maven.config sets Maven properties (-D) that can change versions; Vorda does not read it, so coverage is unknown".into());
    }
    if chain.iter().any(|m| m.profiles) {
        issues.push("Coverage: Maven profiles in this pom.xml can change its dependencies or versions; Vorda does not evaluate profiles, so coverage is unknown".into());
    }
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (level, m) in chain.iter().enumerate() {
        // One POM naming a package twice with different versions: which one Maven uses is not
        // something Vorda guesses.
        let mut versions = BTreeMap::new();
        for d in &m.dependencies {
            if let (Some(group), Some(artifact)) = (expand(&d.group), expand(&d.artifact)) {
                versions
                    .entry(format!("{group}:{artifact}"))
                    .or_insert_with(std::collections::BTreeSet::new)
                    .insert(d.version.as_deref());
            }
        }
        for (name, set) in versions {
            if set.len() > 1 && seen.insert(name.clone()) {
                issues.push(format!("{name} was not checked because a POM declares it more than once with different versions{}", if level > 0 { " (in a parent POM)" } else { "" }));
            }
        }
    }
    let mut boms = std::collections::BTreeSet::new();
    // The direct dependencies transitive resolution starts from, with their exclusions.
    let mut roots = Vec::new();
    for d in chain.iter().flat_map(|m| &m.dependencies) {
        let (Some(group), Some(artifact)) = (expand(&d.group), expand(&d.artifact)) else {
            issues.push(format!("dependency {}:{} was not checked because its name uses a property Vorda cannot resolve", d.group, d.artifact));
            continue;
        };
        if group.is_empty() || artifact.is_empty() {
            issues.push(format!("dependency {group}:{artifact} was not checked because it has no groupId or artifactId"));
            continue;
        }
        let name = format!("{group}:{artifact}");
        if !seen.insert(name.clone()) {
            continue;
        }
        // Offline, a BOM is downloaded for a missing version, never only for a scope. Online, its
        // scope and exclusions shape the transitive dependencies, so it is read either way.
        let managed = match (&d.version, &d.scope) {
            (Some(_), Some(_)) if remote.is_none() => Ok(None),
            (version, _) => management.find(
                &format!("{name}:{}", d.kind),
                read,
                remote,
                version.is_none() || remote.is_some(),
            ),
        };
        let declared = match (&d.version, &managed) {
            (Some(v), _) => Some((v.clone(), expand_why(&properties, v))),
            (None, Ok(m)) => m.as_ref().and_then(|m| m.version.clone()),
            (None, Err(_)) => None,
        };
        let version = match declared {
            Some((_, Ok(v))) if v.starts_with(['[', '(']) || v.contains(',') => {
                issues.push(format!("{name} was not checked because its version {v} is a range, not one version. Fix: pin one version, or scan a resolved dependency list"));
                continue;
            }
            Some((_, Ok(v))) => v,
            Some((raw, Err(why))) => {
                issues.push(format!(
                    "{name} was not checked because its version {raw} {why}"
                ));
                continue;
            }
            None => {
                if let (Err((gav, Some(why))), Some(_)) = (&managed, remote) {
                    if gav != outside.as_ref().map_or("", |o| o.0.as_str())
                        && boms.insert(gav.clone())
                    {
                        issues.push(format!("Coverage: imported BOM {gav} could not be downloaded from Maven Central ({why}), so the versions it sets are not checked"));
                    }
                }
                // Offline, as before downloads existed: any outside parent or import may set it.
                let unread =
                    remote.is_none() && (outside.is_some() || !management.imports.is_empty());
                issues.push(if managed.is_err() || unread {
                    format!("{name} was not checked because its version is set by a parent POM or BOM outside the scanned project")
                } else {
                    format!("{name} was not checked because pom.xml gives it no version")
                });
                continue;
            }
        };
        // A scope left out takes the managed one, and so do exclusions when none are declared.
        let (scope, exclusions) = match managed {
            Ok(m) => {
                let m = m.unwrap_or(Managed {
                    version: None,
                    scope: None,
                    exclusions: Vec::new(),
                });
                let exclusions = merged(expanded(&properties, &d.exclusions), m.exclusions);
                (d.scope.clone().or(m.scope), Ok(exclusions))
            }
            Err((bom, why)) => (
                d.scope.clone(),
                Err(format!(
                    "its dependency management can come from {bom}, which could not be downloaded from Maven Central ({})",
                    why.unwrap_or_default()
                )),
            ),
        };
        if scope.as_deref() != Some("system") {
            roots.push((out.len(), exclusions));
        }
        out.push((name, version, scope.as_deref() == Some("test")));
    }
    match (remote, &outside) {
        (None, _) if !out.is_empty() || !issues.is_empty() => issues.push("Coverage: pom.xml names direct dependencies only; offline scans do not resolve the transitive dependencies Maven adds, so those are not checked (an online scan downloads them from Maven Central)".into()),
        (Some(_), Some((gav, _))) if !out.is_empty() => issues.push(format!("Coverage: the transitive dependencies of this pom.xml were not checked because parent POM {gav} could not be read, and it can set their versions")),
        (Some(fetch), None) => {
            // A direct dependency left unchecked still wins over any transitive version of it.
            let mut chosen: BTreeMap<_, _> = seen.into_iter().map(|name| (name, None)).collect();
            for (i, (name, _, _)) in out.iter().enumerate() {
                chosen.insert(name.clone(), Some(i));
            }
            let mut graph = Graph {
                out,
                chosen,
                read,
                fetch,
                management,
                issues,
                reactor: reactor(path, read),
            };
            graph.resolve(roots);
            return Ok((graph.out, graph.issues));
        }
        _ => {}
    }
    Ok((out, issues))
}

/// Modules of one build read before giving up.
const MAX_MODULES: usize = 1024;

/// The `pom.xml` a `<module>` entry of the POM in `dir` names, `..` resolved.
fn module_file(dir: &Path, module: &str) -> PathBuf {
    let mut file = PathBuf::new();
    for c in dir.join(module.trim()).components() {
        match c {
            std::path::Component::ParentDir => {
                file.pop();
            }
            std::path::Component::CurDir => {}
            c => file.push(c),
        }
    }
    if !file.to_string_lossy().ends_with(".xml") {
        file.push("pom.xml");
    }
    file
}

/// The modules of the build `path` belongs to, by `groupId:artifactId:version`: the outermost
/// aggregator whose `<modules>` reach `path`, and the `<modules>` it lists, recursively.
fn reactor(path: &Path, read: Reader) -> BTreeMap<String, PathBuf> {
    let mut top = path.to_path_buf();
    for file in path.ancestors().skip(2).map(|dir| dir.join("pom.xml")) {
        let Some(project) = read(&file).and_then(|text| tree(&text).ok()) else {
            continue;
        };
        let dir = file.parent().unwrap_or(Path::new(""));
        let lists = project
            .child("modules")
            .iter()
            .flat_map(|ms| ms.all("module"))
            .any(|m| module_file(dir, &m.text) == top);
        if !lists {
            break;
        }
        top = file;
    }
    let mut queue = vec![top];
    let (mut modules, mut seen) = (BTreeMap::new(), std::collections::BTreeSet::new());
    while let Some(file) = queue.pop() {
        if seen.len() >= MAX_MODULES || !seen.insert(file.clone()) {
            continue;
        }
        let Some(project) = read(&file).and_then(|text| tree(&text).ok()) else {
            continue;
        };
        let m = model(&project);
        let parent = m.parent.as_ref();
        if let (Some(g), Some(a), Some(v)) = (
            m.group.clone().or(parent.map(|p| p.0.clone())),
            m.artifact.clone(),
            m.version.clone().or(parent.map(|p| p.2.clone())),
        ) {
            modules.insert(format!("{g}:{a}:{v}"), file.clone());
        }
        let Some(dir) = file.parent() else { continue };
        for module in project
            .child("modules")
            .iter()
            .flat_map(|ms| ms.all("module"))
        {
            queue.push(module_file(dir, &module.text));
        }
    }
    modules
}

/// The direct dependencies resolution starts from, with their exclusions, or why it cannot.
type Roots = Vec<(usize, std::result::Result<Vec<(String, String)>, String>)>;

/// The `<module>` entries of a POM in `dir`, every profile's included (Vorda does not decide
/// which profiles are on), as written and as the file Maven reads, resolved as Maven 3 does: the
/// path joined under `dir` (also when it starts with `/`, as Java joins it, and with `\` read as
/// `/`), then the pom.xml of that path when the file system says it is a folder, and otherwise
/// the path itself as the POM, whatever its name; Maven then reads that file with `.` and `..`
/// dropped from the path as written. `None` when the path uses a property, which can name any
/// folder.
fn listed_modules(project: &Element, dir: &Path) -> Vec<(String, Option<PathBuf>)> {
    let profiles = project.child("profiles").into_iter();
    let lists = project.child("modules").into_iter().chain(
        profiles
            .flat_map(|ps| ps.all("profile"))
            .filter_map(|p| p.child("modules")),
    );
    lists
        .flat_map(|ms| ms.all("module"))
        .map(|m| {
            let name = m.text.trim().to_string();
            let path = name.replace('\\', "/");
            let file = (!path.contains("${")).then(|| {
                let mut joined = dir.join(path.trim_start_matches('/'));
                if joined.is_dir() {
                    joined.push("pom.xml");
                }
                let mut file = PathBuf::new();
                for c in joined.components() {
                    match c {
                        std::path::Component::ParentDir => {
                            file.pop();
                        }
                        std::path::Component::CurDir => {}
                        c => file.push(c),
                    }
                }
                file
            });
            (name, file)
        })
        .collect()
}

/// Offline, the modules each pom.xml lists that the scan does not check, as unchecked rows of
/// that pom.xml: Maven builds them, so their dependencies would otherwise drop out silently.
/// `poms` are the pom.xml files the scan checks below `root`; `excluded` says whether
/// `--exclude` leaves a file out. A module that does not exist is not named: Maven stops on it.
pub(super) fn unread_modules(
    root: &Path,
    poms: &[PathBuf],
    excluded: &dyn Fn(&Path) -> bool,
    read: Reader,
) -> BTreeMap<PathBuf, Vec<String>> {
    let shown = |file: &Path| {
        file.strip_prefix(root)
            .unwrap_or(file)
            .display()
            .to_string()
    };
    // The checked files as the file system resolves them, so a module reached through a link
    // to a checked folder counts as checked.
    let checked: std::collections::BTreeSet<_> = poms
        .iter()
        .filter_map(|pom| std::fs::canonicalize(pom).ok())
        .collect();
    let mut notes = BTreeMap::new();
    for pom in poms {
        let Some(project) = read(pom).and_then(|text| tree(&text).ok()) else {
            continue;
        };
        let dir = pom.parent().unwrap_or(Path::new(""));
        for (name, file) in listed_modules(&project, dir) {
            let why = match file {
                None => "its path uses a property, so Vorda cannot tell which POM Maven builds"
                    .to_string(),
                // Maven stops on a module that does not exist; one the scan checks is not named.
                Some(file)
                    if std::fs::canonicalize(&file)
                        .ok()
                        .is_none_or(|real| checked.contains(&real)) =>
                {
                    continue
                }
                Some(file) => format!(
                    "{} is {}",
                    shown(&file),
                    if file.file_name().is_some_and(|n| n != "pom.xml") {
                        "a POM file not named pom.xml, which Vorda does not read"
                    } else if !file.starts_with(root) {
                        "outside the scanned folder"
                    } else if excluded(&file) {
                        "excluded from the scan"
                    } else {
                        "not read by this scan"
                    }
                ),
            };
            notes.entry(pom.clone()).or_insert_with(Vec::new).push(format!(
                "Maven module {name} was not checked because {why}, so its dependencies are not checked"
            ));
        }
    }
    notes
}

/// How deep transitive resolution goes, and how many packages one pom.xml may list.
const MAX_DEPTH: usize = 32;
const MAX_LISTED: usize = 4096;

/// A dependency a downloaded POM passes on, as its own properties and management set it.
struct Child {
    name: String,
    key: String,
    version: std::result::Result<String, String>,
    scope: Option<String>,
    optional: bool,
    exclusions: Vec<(String, String)>,
}

/// What `group:artifact:version` depends on: its POM and parents from Maven Central, and whether
/// a profile there can turn itself on.
fn children(
    (group, artifact, version): (&str, &str, &str),
    reactor: &BTreeMap<String, PathBuf>,
    read: Reader,
    fetch: Remote,
) -> std::result::Result<(Vec<Child>, bool), String> {
    let local = reactor
        .get(&format!("{group}:{artifact}:{version}"))
        .and_then(|file| Some((model(&tree(&read(file)?).ok()?), file.clone())));
    let (pom, here) = match local {
        Some((pom, file)) => (pom, Some(file)),
        None => (downloaded(fetch, group, artifact, version)?, None),
    };
    if pom.relocated {
        return Err("its POM moves it to other coordinates, which Vorda does not follow".into());
    }
    let (mut chain, outside) = chain(pom, here, read, Some(fetch)).map_err(|e| e.to_string())?;
    // A profile that is on wins over what the POM itself declares, as Maven injects it.
    for m in &mut chain {
        let (dependencies, managed, properties) = std::mem::take(&mut m.on);
        m.properties.extend(properties);
        m.dependencies.splice(0..0, dependencies);
        m.managed.splice(0..0, managed);
    }
    if let Some((gav, why)) = outside {
        return Err(format!(
            "its parent POM {gav} could not be downloaded ({})",
            why.unwrap_or_default()
        ));
    }
    let properties = properties(&chain);
    let mut management = Management::new(&chain, None, 0);
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for d in chain.iter().flat_map(|m| &m.dependencies) {
        let (group, artifact) = (
            expand_why(&properties, &d.group),
            expand_why(&properties, &d.artifact),
        );
        let (Ok(group), Ok(artifact)) = (group, artifact) else {
            out.push(Child {
                name: format!("{}:{}", d.group, d.artifact),
                key: String::new(),
                version: Err("its name uses a property Vorda cannot resolve".into()),
                scope: d.scope.clone(),
                optional: d.optional,
                exclusions: Vec::new(),
            });
            continue;
        };
        let name = format!("{group}:{artifact}");
        if !seen.insert(name.clone()) {
            continue;
        }
        let key = format!("{name}:{}", d.kind);
        // A BOM is read for a pinned version too: it can still set the scope and exclusions.
        let managed = management.find(&key, read, Some(fetch), true);
        // Maven merges a managed entry's scope and exclusions into the dependency as well.
        let (managed, kept) = match managed {
            Ok(Some(m)) => (Ok(m.version), (m.scope, m.exclusions)),
            Ok(None) => (Ok(None), (None, Vec::new())),
            Err(missing) => (Err(missing), (None, Vec::new())),
        };
        let scope = d.scope.clone().or(kept.0);
        let version = match (&d.version, managed) {
            (Some(raw), _) => {
                expand_why(&properties, raw).map_err(|why| format!("its version {raw} {why}"))
            }
            (None, Ok(Some((raw, version)))) => {
                version.map_err(|why| format!("its version {raw} {why}"))
            }
            (None, Ok(None)) => Err(format!(
                "the POM of {group}:{artifact}:{version} gives it no version"
            )),
            (None, Err((gav, why))) => Err(format!(
                "its version is set by {gav}, which could not be downloaded ({})",
                why.unwrap_or_default()
            )),
        };
        let exclusions = merged(expanded(&properties, &d.exclusions), kept.1);
        out.push(Child {
            name,
            key,
            version,
            scope,
            optional: d.optional,
            exclusions,
        });
    }
    Ok((out, profiled(&chain)))
}

/// Whether a profile Vorda cannot decide adds dependencies, or sets a property a dependency's
/// name or version reads, directly or through other properties (as deep as expansion goes).
fn profiled(chain: &[Model]) -> bool {
    let mut set: std::collections::BTreeSet<String> = chain
        .iter()
        .flat_map(|m| &m.activated.1)
        .map(|p| format!("${{{p}}}"))
        .collect();
    let reads = |set: &std::collections::BTreeSet<String>, raw: &str| {
        set.iter().any(|p| raw.contains(p.as_str()))
    };
    for _ in 0..MAX_EXPANSIONS {
        let more: Vec<String> = chain
            .iter()
            .flat_map(|m| &m.properties)
            .filter(|(_, value)| reads(&set, value))
            .map(|(name, _)| format!("${{{name}}}"))
            .filter(|p| !set.contains(p))
            .collect();
        if more.is_empty() {
            break;
        }
        set.extend(more);
    }
    chain.iter().any(|m| m.activated.0)
        || chain
            .iter()
            .flat_map(|m| m.dependencies.iter().chain(&m.managed))
            .flat_map(|d| [Some(&d.group), Some(&d.artifact), d.version.as_ref()])
            .flatten()
            .any(|v| reads(&set, v))
}

/// Maven's transitive resolution, breadth first: the nearest declaration of a package wins (the
/// first one on a tie), the root's dependency management sets transitive versions and scopes,
/// and test, provided and optional dependencies of a dependency are not passed on.
struct Graph<'a> {
    /// (name, version, test only); the direct dependencies come first.
    out: Vec<(String, String, bool)>,
    /// Every package name decided so far, and its place in `out` when it is listed.
    chosen: BTreeMap<String, Option<usize>>,
    read: Reader<'a>,
    fetch: Remote<'a>,
    management: Management,
    issues: Vec<String>,
    /// The modules of this build, which Maven reads from the build itself, never a repository.
    reactor: BTreeMap<String, PathBuf>,
}

impl Graph<'_> {
    fn resolve(&mut self, roots: Roots) {
        let direct = self.out.len();
        let mut unresolved: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut queue = std::collections::VecDeque::new();
        for (i, exclusions) in roots {
            match exclusions {
                Ok(exclusions) => queue.push_back((i, exclusions, 1)),
                Err(why) => unresolved
                    .entry(why)
                    .or_default()
                    .push(format!("{}:{}", self.out[i].0, self.out[i].1)),
            }
        }
        // (from, to, the root's managed scope of `to`: test only or not, or `None` to derive it)
        let mut edges = Vec::new();
        let mut profiles = Vec::new();
        let mut capped = Vec::new();
        while let Some((from, exclusions, depth)) = queue.pop_front() {
            let (name, version) = (self.out[from].0.clone(), self.out[from].1.clone());
            let gav = format!("{name}:{version}");
            let Some((group, artifact)) = name.split_once(':') else {
                continue;
            };
            if depth > MAX_DEPTH {
                unresolved
                    .entry(format!("it is more than {MAX_DEPTH} dependencies deep"))
                    .or_default()
                    .push(gav);
                continue;
            }
            let list = match children(
                (group, artifact, &version),
                &self.reactor,
                self.read,
                self.fetch,
            ) {
                Ok((list, activated)) => {
                    if activated {
                        profiles.push(gav.clone());
                    }
                    list
                }
                Err(why) => {
                    unresolved.entry(why).or_default().push(gav);
                    continue;
                }
            };
            for child in list {
                if child.optional
                    || matches!(
                        child.scope.as_deref(),
                        Some("test" | "provided" | "system" | "import")
                    )
                    || excluded(&exclusions, &child.name)
                {
                    continue;
                }
                let managed = match child.key.is_empty() {
                    true => Ok(None),
                    false => self
                        .management
                        .find(&child.key, self.read, Some(self.fetch), true),
                };
                // Root management's scope is not derived from the path: it makes the package
                // test only, or not, whatever reaches it.
                let test = match &managed {
                    Ok(Some(Managed { scope: Some(s), .. })) => Some(s == "test"),
                    _ => None,
                };
                if let Some(to) = self.chosen.get(&child.name) {
                    edges.extend(to.map(|to| (from, to, test)));
                    continue;
                }
                self.chosen.insert(child.name.clone(), None);
                let mut exclusions = exclusions.clone();
                exclusions.extend(child.exclusions);
                let version = match managed {
                    Ok(Some(Managed {
                        version: Some((raw, version)),
                        exclusions: more,
                        ..
                    })) => {
                        exclusions.extend(more);
                        version.map_err(|why| format!("its managed version {raw} {why}"))
                    }
                    Ok(m) => {
                        exclusions.extend(m.map(|m| m.exclusions).unwrap_or_default());
                        child.version
                    }
                    Err((bom, why)) => Err(match why {
                        Some(why) => format!("its version can be set by {bom}, which could not be downloaded from Maven Central ({why})"),
                        None => format!("its version can be set by {bom}, which Vorda could not read"),
                    }),
                };
                let version = match version {
                    Ok(v) if v.starts_with(['[', '(']) || v.contains(',') => {
                        Err(format!("its version {v} is a range, not one version"))
                    }
                    Ok(_) if self.out.len() >= MAX_LISTED => {
                        capped.push(child.name);
                        continue;
                    }
                    v => v,
                };
                match version {
                    Ok(version) => {
                        let to = self.out.len();
                        self.out.push((child.name.clone(), version, false));
                        self.chosen.insert(child.name, Some(to));
                        edges.push((from, to, test));
                        queue.push_back((to, exclusions, depth + 1));
                    }
                    Err(why) => self.issues.push(format!(
                        "{} (a dependency of {gav}) was not checked because {why}",
                        child.name
                    )),
                }
            }
        }
        // A package is test only unless some path to it from a non-test dependency is not.
        let mut reached: Vec<bool> = self.out.iter().map(|o| !o.2).collect();
        reached[direct..].fill(false);
        let mut changed = true;
        while changed {
            changed = false;
            for &(from, to, test) in &edges {
                let on = match test {
                    Some(test) => !test,
                    None => reached[from],
                };
                if to >= direct && on && !reached[to] {
                    reached[to] = true;
                    changed = true;
                }
            }
        }
        for (o, reached) in self.out.iter_mut().zip(reached).skip(direct) {
            o.2 = !reached;
        }
        for (why, packages) in unresolved {
            let verb = if packages.len() == 1 {
                "depends"
            } else {
                "depend"
            };
            self.issues.push(format!("Coverage: Vorda could not read what {} {verb} on ({why}), so those transitive dependencies are not checked", first_five(&packages)));
        }
        if !capped.is_empty() {
            self.issues.push(format!(
                "Coverage: this pom.xml already lists {MAX_LISTED} packages, so {} {} not checked",
                first_five(&capped),
                if capped.len() == 1 { "was" } else { "were" }
            ));
        }
        if let Some(first) = profiles.first() {
            self.issues.push(format!("Coverage: Maven profiles that depend on the JDK, OS or files in {} downloaded POM(s) (first: {first}) can change transitive dependencies; Vorda does not evaluate them, so coverage is unknown", profiles.len()));
        }
    }
}

/// Up to five names, then how many more.
fn first_five(names: &[String]) -> String {
    match names.len() {
        n if n > 5 => format!("{} and {} more", names[..5].join(", "), n - 5),
        _ => names.join(", "),
    }
}

/// Whether an exclusion (`*` for any part) leaves `name` out.
fn excluded(exclusions: &[(String, String)], name: &str) -> bool {
    let (group, artifact) = name.split_once(':').unwrap_or((name, ""));
    exclusions
        .iter()
        .any(|(g, a)| (g == "*" || g == group) && (a == "*" || a == artifact))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(list: &[(&str, &str)]) -> impl Fn(&Path) -> Option<String> {
        let list: Vec<(PathBuf, String)> = list
            .iter()
            .map(|(p, t)| (PathBuf::from(p), t.to_string()))
            .collect();
        move |path| {
            list.iter()
                .find(|(p, _)| p == &normalize(path))
                .map(|(_, t)| t.clone())
        }
    }
    fn normalize(path: &Path) -> PathBuf {
        let mut out = PathBuf::new();
        for c in path.components() {
            match c {
                std::path::Component::ParentDir => {
                    out.pop();
                }
                c => out.push(c),
            }
        }
        out
    }
    fn dep(g: &str, a: &str, rest: &str) -> String {
        format!("<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId>{rest}</dependency>")
    }
    fn scan(text: &str, others: &[(&str, &str)]) -> (Vec<String>, Vec<String>) {
        let read = files(others);
        let (deps, issues) = report(Path::new("/p/app/pom.xml"), text, &read, None).unwrap();
        let deps = deps
            .into_iter()
            .map(|(n, v, test)| format!("{n}@{v}{}", if test { " test" } else { "" }))
            .collect();
        (deps, issues)
    }
    const TRANSITIVE: &str = "Coverage: pom.xml names direct dependencies only";

    #[test]
    fn reads_declared_versions_properties_and_management() {
        let pom = format!(
            "<?xml version=\"1.0\"?><project xmlns=\"http://maven.apache.org/POM/4.0.0\"><groupId>g</groupId><artifactId>app</artifactId><version>2.0</version>\
             <properties><xs.version>1.4.5</xs.version><nested>${{xs.version}}</nested></properties>\
             <dependencyManagement><dependencies>{}</dependencies></dependencyManagement>\
             <dependencies>{}{}{}{}{}{}{}</dependencies>\
             <build><plugins><plugin><dependencies>{}</dependencies></plugin></plugins></build></project>",
            dep("org.managed", "m", "<version>3.1</version><scope>test</scope>"),
            dep("com.thoughtworks.xstream", "xstream", "<version>${xs.version}</version>"),
            dep("org.n", "nested", "<version>${nested}</version>"),
            dep("g", "sibling", "<version>${project.version}</version>"),
            dep("junit", "junit", "<version>4.12</version><scope>test</scope>"),
            dep("org.managed", "m", ""),
            dep("org.r", "ranged", "<version>[1.0,2.0)</version>"),
            dep("org.u", "unset", "<version>${nowhere}</version>"),
            dep("org.plugin", "only", "<version>1</version>"),
        );
        let (deps, issues) = scan(&pom, &[]);
        assert_eq!(
            deps,
            [
                "com.thoughtworks.xstream:xstream@1.4.5",
                "org.n:nested@1.4.5",
                "g:sibling@2.0",
                "junit:junit@4.12 test",
                "org.managed:m@3.1 test"
            ]
        );
        assert_eq!(issues.len(), 3, "{issues:?}");
        assert!(issues[0]
            .starts_with("org.r:ranged was not checked because its version [1.0,2.0) is a range"));
        assert!(issues[1].starts_with(
            "org.u:unset was not checked because its version ${nowhere} uses a property"
        ));
        assert!(issues[2].starts_with(TRANSITIVE));
    }

    #[test]
    fn inherits_from_a_parent_inside_the_project() {
        let parent = format!(
            "<project><groupId>g</groupId><artifactId>parent</artifactId><version>1</version>\
             <properties><lib.version>1.0</lib.version><other>5</other></properties>\
             <dependencyManagement><dependencies>{}</dependencies></dependencyManagement>\
             <dependencies>{}</dependencies></project>",
            dep("org.lib", "lib", "<version>${lib.version}</version>"),
            dep("org.common", "common", "<version>${other}</version>"),
        );
        let child = format!(
            "<project><parent><groupId>g</groupId><artifactId>parent</artifactId><version>1</version></parent>\
             <artifactId>app</artifactId><properties><lib.version>2.0</lib.version></properties>\
             <dependencies>{}{}</dependencies></project>",
            dep("org.lib", "lib", ""),
            dep("g", "core", "<version>${project.version}</version>"),
        );
        let (deps, issues) = scan(&child, &[("/p/pom.xml", &parent)]);
        assert_eq!(deps, ["org.lib:lib@2.0", "g:core@1", "org.common:common@5"]);
        assert_eq!(issues.len(), 1);
        assert!(issues[0].starts_with(TRANSITIVE));
    }

    #[test]
    fn a_parent_or_bom_outside_the_project_leaves_its_versions_unchecked() {
        let outside = format!(
            "<project><parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>4.1.2</version></parent>\
             <artifactId>app</artifactId><dependencies>{}{}</dependencies></project>",
            dep("com.thoughtworks.xstream", "xstream", "<version>1.4.5</version>"),
            dep("org.springframework.boot", "spring-boot-starter-web", ""),
        );
        // ../pom.xml exists but is another project: Maven would not use it either.
        let unrelated =
            "<project><groupId>x</groupId><artifactId>y</artifactId><version>1</version></project>";
        let (deps, issues) = scan(&outside, &[("/p/pom.xml", unrelated)]);
        assert_eq!(deps, ["com.thoughtworks.xstream:xstream@1.4.5"]);
        assert_eq!(issues[0], "Coverage: parent POM org.springframework.boot:spring-boot-starter-parent:4.1.2 is not inside the scanned project (or could not be read), so the dependencies and versions it sets are not checked");
        assert!(issues[1].starts_with("org.springframework.boot:spring-boot-starter-web was not checked because its version is set by a parent POM or BOM outside"));
        assert!(issues[2].starts_with(TRANSITIVE));

        let bom = format!(
            "<project><groupId>g</groupId><artifactId>app</artifactId><version>1</version>\
             <dependencyManagement><dependencies>{}{}</dependencies></dependencyManagement>\
             <dependencies>{}{}</dependencies></project>",
            dep(
                "org.bom",
                "bom",
                "<version>1</version><type>pom</type><scope>import</scope>"
            ),
            dep("org.local", "managed", "<version>7</version>"),
            dep("org.local", "managed", ""),
            dep("org.from", "bom", ""),
        );
        let (deps, issues) = scan(&bom, &[]);
        assert_eq!(deps, ["org.local:managed@7"]);
        assert!(issues[0].starts_with("org.from:bom was not checked because its version is set by a parent POM or BOM outside"));
        assert_eq!(issues.len(), 2);
    }

    #[test]
    fn profiles_and_versionless_entries_are_named() {
        let pom = format!(
            "<project><groupId>g</groupId><artifactId>app</artifactId><version>1</version>\
             <dependencies>{}</dependencies><profiles><profile><id>p</id><properties><v>2</v></properties></profile></profiles></project>",
            dep("org.none", "none", ""),
        );
        let (deps, issues) = scan(&pom, &[]);
        assert!(deps.is_empty());
        assert!(issues[0].starts_with("Coverage: Maven profiles"));
        assert_eq!(
            issues[1],
            "org.none:none was not checked because pom.xml gives it no version"
        );
        assert!(issues[2].starts_with(TRANSITIVE));
    }

    #[test]
    fn duplicate_and_nameless_entries_are_named() {
        let pom = format!(
            "<project><groupId>g</groupId><artifactId>app</artifactId><version>1</version><dependencies>{}{}{}{}{}</dependencies></project>",
            dep("org.twice", "same", "<version>1</version>"),
            dep("org.twice", "same", "<version>1</version><classifier>tests</classifier>"),
            dep("org.twice", "differ", "<version>1</version>"),
            dep("org.twice", "differ", "<version>2</version>"),
            dep("", "nameless", "<version>1</version>"),
        );
        let (deps, issues) = scan(&pom, &[]);
        assert_eq!(deps, ["org.twice:same@1"]);
        assert_eq!(issues[0], "org.twice:differ was not checked because a POM declares it more than once with different versions");
        assert_eq!(
            issues[1],
            "dependency :nameless was not checked because it has no groupId or artifactId"
        );
        assert!(issues[2].starts_with(TRANSITIVE));
    }

    #[test]
    fn an_empty_relative_path_means_no_local_parent() {
        let parent = "<project><groupId>g</groupId><artifactId>parent</artifactId><version>1</version><properties><v>9</v></properties></project>";
        let child = format!(
            "<project><parent><groupId>g</groupId><artifactId>parent</artifactId><version>1</version><relativePath/></parent>\
             <artifactId>app</artifactId><dependencies>{}{}</dependencies></project>",
            dep("org.cdata", "lib", "<version><![CDATA[1.0]]></version>"),
            dep("org.prop", "lib", "<version>${v}</version>"),
        );
        let (deps, issues) = scan(&child, &[("/p/pom.xml", parent)]);
        assert_eq!(deps, ["org.cdata:lib@1.0"]);
        assert!(issues[0].starts_with("Coverage: parent POM g:parent:1 is not inside"));
        assert!(issues[1]
            .starts_with("org.prop:lib was not checked because its version ${v} uses a property"));
    }

    #[test]
    fn follows_an_explicit_relative_path_to_a_matching_parent_only() {
        let parent = "<project><groupId>g</groupId><artifactId>parent</artifactId><version>1</version><properties><v>9</v></properties></project>";
        let child = |relative: &str, version: &str| {
            format!(
                "<project><parent><groupId>g</groupId><artifactId>parent</artifactId><version>{version}</version><relativePath>{relative}</relativePath></parent>\
                 <artifactId>app</artifactId><dependencies>{}</dependencies></project>",
                dep("org.prop", "lib", "<version>${v}</version>"),
            )
        };
        let files = [("/p/build/pom.xml", parent)];
        for relative in ["../build/pom.xml", "../build"] {
            assert_eq!(
                scan(&child(relative, "1"), &files).0,
                ["org.prop:lib@9"],
                "{relative}"
            );
        }
        // Same groupId and artifactId, another version: not this project's parent.
        let (deps, issues) = scan(&child("../build", "2"), &files);
        assert!(deps.is_empty());
        assert!(issues[0].starts_with("Coverage: parent POM g:parent:2 is not inside"));
    }

    #[test]
    fn only_profiles_that_change_dependencies_or_versions_are_named() {
        let with = |profile: &str| {
            let pom = format!("<project><artifactId>a</artifactId><profiles><profile><id>p</id>{profile}</profile></profiles></project>");
            scan(&pom, &[]).1
        };
        for quiet in [
            "",
            "<properties/>",
            "<activation><activeByDefault>true</activeByDefault></activation>",
            "<dependencies/>",
        ] {
            assert!(with(quiet).is_empty(), "{quiet}");
        }
        for changes in [
            "<properties><v>2</v></properties>",
            &format!(
                "<dependencies>{}</dependencies>",
                dep("a", "b", "<version>1</version>")
            ),
            "<dependencyManagement/>",
        ] {
            assert!(
                with(changes)[0].starts_with("Coverage: Maven profiles"),
                "{changes}"
            );
        }
    }

    #[test]
    fn nesting_is_capped_at_64_levels() {
        let read = files(&[]);
        let nested = |levels: usize| {
            format!(
                "<project>{}{}</project>",
                "<a>".repeat(levels),
                "</a>".repeat(levels)
            )
        };
        assert!(report(Path::new("/p/pom.xml"), &nested(63), &read, None).is_ok());
        assert!(report(Path::new("/p/pom.xml"), &nested(64), &read, None).is_err());
    }

    #[test]
    fn parent_cycles_and_runaway_properties_stop() {
        let pom = |own: &str, parent: &str| {
            format!("<project><parent><groupId>g</groupId><artifactId>{parent}</artifactId><version>1</version><relativePath>../{parent}</relativePath></parent><artifactId>{own}</artifactId></project>")
        };
        let (a, b) = (pom("a", "b"), pom("b", "a"));
        let read = files(&[("/p/a/pom.xml", &a), ("/p/b/pom.xml", &b)]);
        let cycle = report(Path::new("/p/a/pom.xml"), &a, &read, None);
        assert!(cycle.is_err_and(|e| e.to_string().contains("more than 16 parent POMs")));

        let pom = format!(
            "<project><groupId>g</groupId><artifactId>a</artifactId><version>1</version><properties><x>${{x}}${{x}}</x><long>{}</long></properties><dependencies>{}{}{}</dependencies></project>",
            "1".repeat(1025),
            dep("org.loop", "lib", "<version>${x}</version>"),
            dep("org.long", "lib", "<version>${long}</version>"),
            dep("org.exact", "lib", "<version>[1.0]</version>"),
        );
        let fits = format!(
            "<project><properties><v>{}</v></properties><dependencies>{}</dependencies></project>",
            "1".repeat(1022),
            dep("org.fits", "lib", "<version>1.${v}</version>")
                + &dep("org.over", "lib", "<version>123.${v}</version>"),
        );
        let (deps, issues) = scan(&fits, &[]);
        assert_eq!(deps, [format!("org.fits:lib@1.{}", "1".repeat(1022))]);
        assert_eq!(issues[0], "org.over:lib was not checked because its version 123.${v} expands to more than 1,024 bytes");
        let (deps, issues) = scan(&pom, &[]);
        assert!(deps.is_empty());
        assert!(issues[0].starts_with(
            "org.loop:lib was not checked because its version ${x} uses properties nested too deeply"
        ));
        assert_eq!(issues[1], "org.long:lib was not checked because its version ${long} expands to more than 1,024 bytes");
        assert!(issues[2]
            .starts_with("org.exact:lib was not checked because its version [1.0] is a range"));
    }

    #[test]
    fn maven_precedence_details() {
        let parent = format!(
            "<project><groupId>g</groupId><artifactId>parent</artifactId><version>1</version>\
             <dependencyManagement><dependencies>{}</dependencies></dependencyManagement></project>",
            dep("x", "y", "<version>1</version>"),
        );
        let child = format!(
            "<project><parent><groupId>g</groupId><artifactId>parent</artifactId><version>1</version></parent><artifactId>app</artifactId>\
             <properties><version>7</version></properties>\
             <dependencyManagement><dependencies>{}</dependencies></dependencyManagement>\
             <dependencies>{}{}{}{}</dependencies></project>",
            dep("x", "y", "<version>2</version><type>test-jar</type>"),
            dep("x", "y", ""),
            dep("org.v", "user", "<version>${version}</version>"),
            dep("${project.groupId}", "twice", "<version>1</version>"),
            dep("g", "twice", "<version>2</version>"),
        );
        let (deps, issues) = scan(&child, &[("/p/pom.xml", &parent)]);
        // The plain jar takes the parent's management, not the child's test-jar entry; a user
        // property named `version` wins over the project version.
        assert_eq!(deps, ["x:y@1", "org.v:user@7"]);
        assert_eq!(issues[0], "g:twice was not checked because a POM declares it more than once with different versions");
        assert!(issues[1].starts_with(TRANSITIVE));

        let config = "-Dlib.version=9\n";
        let (_, issues) = scan(
            &child,
            &[("/p/pom.xml", &parent), ("/p/.mvn/maven.config", config)],
        );
        assert!(issues[0].starts_with("Coverage: .mvn/maven.config sets Maven properties"));
        let define = [
            ("/p/pom.xml", parent.as_str()),
            ("/p/.mvn/maven.config", "--define=lib.version=9\n"),
        ];
        assert!(scan(&child, &define).1[0]
            .starts_with("Coverage: .mvn/maven.config sets Maven properties"));
        let (_, issues) = scan(
            &child,
            &[
                ("/p/pom.xml", &parent),
                ("/p/.mvn/maven.config", "--batch-mode\n"),
            ],
        );
        assert!(!issues[0].contains("maven.config"));
    }

    #[test]
    fn a_project_with_no_dependencies_is_complete() {
        assert_eq!(
            scan("<project><artifactId>a</artifactId></project>", &[]),
            (vec![], vec![])
        );
    }

    #[test]
    fn rejects_what_it_cannot_read_safely() {
        let read = files(&[]);
        for text in [
            "<!DOCTYPE project [<!ENTITY x \"1\">]><project/>",
            "<project><version>&x;</version></project>",
            "<notaproject/>",
            "<project></other>",
            "<project><a>",
        ] {
            assert!(
                report(Path::new("/p/pom.xml"), text, &read, None).is_err(),
                "{text}"
            );
        }
    }

    /// Scans `text` online against a repository of `poms` ("g:a:v" -> text); returns the
    /// dependencies, the issues and the coordinates downloaded, in order.
    fn online(text: &str, poms: &[(&str, &str)]) -> (Vec<String>, Vec<String>, Vec<String>) {
        let asked = std::cell::RefCell::new(Vec::new());
        let fetch = |g: &str, a: &str, v: &str| {
            let gav = format!("{g}:{a}:{v}");
            asked.borrow_mut().push(gav.clone());
            poms.iter()
                .find(|(k, _)| *k == gav)
                .map(|(_, t)| t.to_string())
                .ok_or_else(|| "HTTP 404".to_string())
        };
        let (deps, issues) =
            report(Path::new("/p/app/pom.xml"), text, &|_| None, Some(&fetch)).unwrap();
        let deps = deps
            .into_iter()
            .map(|(n, v, test)| format!("{n}@{v}{}", if test { " test" } else { "" }))
            .collect();
        (deps, issues, asked.into_inner())
    }
    fn parent(g: &str, a: &str, v: &str) -> String {
        format!("<parent><groupId>{g}</groupId><artifactId>{a}</artifactId><version>{v}</version></parent>")
    }

    #[test]
    fn online_downloads_outside_parents_and_their_parents() {
        let child = format!(
            "<project>{}<artifactId>app</artifactId><dependencies>{}{}</dependencies></project>",
            parent("org.sb", "starter", "4"),
            dep("org.apache.commons", "commons-lang3", ""),
            dep("org.own", "own", "<version>${own.version}</version>"),
        );
        let starter = format!("<project>{}<artifactId>starter</artifactId><properties><own.version>7</own.version></properties></project>", parent("org.sb", "deps", "4"));
        let deps = format!(
            "<project><groupId>org.sb</groupId><artifactId>deps</artifactId><version>4</version>\
             <properties><lang3.version>3.20.0</lang3.version><own.version>1</own.version></properties>\
             <dependencyManagement><dependencies>{}</dependencies></dependencyManagement></project>",
            dep("org.apache.commons", "commons-lang3", "<version>${lang3.version}</version><scope>test</scope>")
        );
        let (found, issues, asked) = online(
            &child,
            &[("org.sb:starter:4", &starter), ("org.sb:deps:4", &deps)],
        );
        // The nearer parent's property wins, as in Maven; managed scope applies.
        assert_eq!(
            found,
            [
                "org.apache.commons:commons-lang3@3.20.0 test",
                "org.own:own@7"
            ]
        );
        assert_eq!(issues, ["Coverage: Vorda could not read what org.apache.commons:commons-lang3:3.20.0, org.own:own:7 depend on (HTTP 404), so those transitive dependencies are not checked"]);
        assert_eq!(asked[..2], ["org.sb:starter:4", "org.sb:deps:4"]);
        // Offline, the same pom.xml names the outside parent and leaves commons-lang3 unchecked.
        let (found, issues) = scan(&child, &[]);
        assert_eq!(found, Vec::<String>::new());
        assert!(issues[0].starts_with("Coverage: parent POM org.sb:starter:4 is not inside the scanned project (or could not be read)"));
        assert!(issues[1].starts_with("org.apache.commons:commons-lang3 was not checked because its version is set by a parent POM or BOM outside"));
        assert!(issues[2].starts_with(
            "org.own:own was not checked because its version ${own.version} uses a property"
        ));
    }

    #[test]
    fn online_names_a_parent_it_cannot_download() {
        let child = format!(
            "<project>{}<artifactId>app</artifactId><dependencies>{}</dependencies></project>",
            parent("org.p", "p", "1"),
            dep("org.x", "x", ""),
        );
        let (found, issues, _) = online(&child, &[]);
        assert!(found.is_empty());
        assert_eq!(issues[0], "Coverage: parent POM org.p:p:1 is not inside the scanned project and could not be downloaded from Maven Central (HTTP 404), so the dependencies and versions it sets are not checked");
        assert!(issues[1].starts_with(
            "org.x:x was not checked because its version is set by a parent POM or BOM outside"
        ));
        // A POM that names other coordinates is not the parent.
        let impostor = "<project><groupId>org.p</groupId><artifactId>p</artifactId><version>2</version></project>";
        let (_, issues, _) = online(&child, &[("org.p:p:1", impostor)]);
        assert!(issues[0].contains("could not be downloaded from Maven Central (the downloaded POM names other coordinates)"));
    }

    #[test]
    fn online_reads_imported_boms_only_as_needed_and_in_order() {
        let import = |a: &str, v: &str| {
            dep(
                "org.b",
                a,
                &format!("<version>{v}</version><type>pom</type><scope>import</scope>"),
            )
        };
        let child = format!(
            "<project><groupId>g</groupId><artifactId>app</artifactId><version>1</version>\
             <properties><first.version>1</first.version><x.version>99</x.version></properties>\
             <dependencyManagement><dependencies>{}{}{}{}</dependencies></dependencyManagement>\
             <dependencies>{}{}{}{}</dependencies></project>",
            dep("org.x", "own", "<version>5</version>"),
            import("first", "${first.version}"),
            import("second", "2"),
            import("third", "3"),
            dep("org.x", "own", ""),
            dep("org.x", "x", ""),
            dep("org.x", "y", ""),
            dep("org.x", "scoped", "<version>1</version>"),
        );
        let first = format!(
            "<project><groupId>org.b</groupId><artifactId>first</artifactId><version>1</version>\
             <properties><x.version>2.1</x.version></properties>\
             <dependencyManagement><dependencies>{}</dependencies></dependencyManagement></project>",
            dep("org.x", "x", "<version>${x.version}</version>")
        );
        let second = format!(
            "<project><groupId>org.b</groupId><artifactId>second</artifactId><version>2</version>\
             <dependencyManagement><dependencies>{}{}</dependencies></dependencyManagement></project>",
            dep("org.x", "x", "<version>9</version>"),
            dep("org.x", "y", "<version>3</version>"),
        );
        let (found, issues, asked) = online(
            &child,
            &[("org.b:first:1", &first), ("org.b:second:2", &second)],
        );
        // The project's own entry beats every BOM; the first BOM wins, expanded in its own
        // properties. Online, a BOM is read for a dependency with a version too (its scope and
        // exclusions shape the transitive dependencies), so the missing third one is named.
        assert_eq!(
            found,
            ["org.x:own@5", "org.x:x@2.1", "org.x:y@3", "org.x:scoped@1"]
        );
        assert_eq!(issues[1], "Coverage: Vorda could not read what org.x:scoped:1 depends on (its dependency management can come from org.b:third:3, which could not be downloaded from Maven Central (HTTP 404)), so those transitive dependencies are not checked");
        assert_eq!(issues.len(), 2, "{issues:?}");
        let boms = |asked: Vec<String>| -> Vec<String> {
            asked
                .into_iter()
                .filter(|g| g.starts_with("org.b:"))
                .collect()
        };
        assert_eq!(
            boms(asked),
            ["org.b:first:1", "org.b:second:2", "org.b:third:3"]
        );
        // Not in the first two BOMs: the third is asked once, and named once when it is missing.
        let more = child.replace(
            "</dependencies></project>",
            &format!(
                "{}{}</dependencies></project>",
                dep("org.x", "z", ""),
                dep("org.x", "w", "")
            ),
        );
        let (found, issues, asked) = online(
            &more,
            &[("org.b:first:1", &first), ("org.b:second:2", &second)],
        );
        assert_eq!(found.len(), 4);
        assert_eq!(
            boms(asked),
            ["org.b:first:1", "org.b:second:2", "org.b:third:3"]
        );
        assert_eq!(issues[0], "Coverage: imported BOM org.b:third:3 could not be downloaded from Maven Central (HTTP 404), so the versions it sets are not checked");
        assert!(issues[1].starts_with(
            "org.x:z was not checked because its version is set by a parent POM or BOM outside"
        ));
        assert!(issues[2].starts_with(
            "org.x:w was not checked because its version is set by a parent POM or BOM outside"
        ));
        assert!(issues[4].starts_with("Coverage: Vorda could not read what org.x:scoped:1 depends on (its dependency management can come from org.b:third:3"));
        assert_eq!(issues.len(), 5, "{issues:?}");
    }

    #[test]
    fn online_bom_imports_stop_at_four_deep() {
        let bom = |n: usize| {
            format!(
                "<project><groupId>org.b</groupId><artifactId>b{n}</artifactId><version>1</version>\
                 <dependencyManagement><dependencies>{}</dependencies></dependencyManagement></project>",
                dep("org.b", &format!("b{}", n + 1), "<version>1</version><type>pom</type><scope>import</scope>")
            )
        };
        let boms: Vec<(String, String)> =
            (0..8).map(|n| (format!("org.b:b{n}:1"), bom(n))).collect();
        let boms: Vec<(&str, &str)> = boms.iter().map(|(k, t)| (k.as_str(), t.as_str())).collect();
        let child = bom(usize::MAX - 1)
            .replace("b18446744073709551614", "app")
            .replace("b18446744073709551615", "b0");
        let child = child.replace(
            "</project>",
            &format!(
                "<dependencies>{}</dependencies></project>",
                dep("org.x", "x", "")
            ),
        );
        let (_, issues, asked) = online(&child, &boms);
        assert_eq!(asked.len(), 4);
        assert_eq!(issues[0], "Coverage: imported BOM org.b:b4:1 could not be downloaded from Maven Central (BOMs import each other more than 4 deep), so the versions it sets are not checked");
    }

    #[test]
    fn online_follows_at_most_16_parents() {
        let pom = |n: usize, last: usize| {
            let up = if n < last {
                parent("g", &format!("p{}", n + 1), "1")
            } else {
                String::new()
            };
            format!("<project>{up}<groupId>g</groupId><artifactId>p{n}</artifactId><version>1</version></project>")
        };
        for (last, ok) in [(16, true), (17, false)] {
            let poms: Vec<(String, String)> = (1..=last)
                .map(|n| (format!("g:p{n}:1"), pom(n, last)))
                .collect();
            let fetch = |g: &str, a: &str, v: &str| {
                let gav = format!("{g}:{a}:{v}");
                poms.iter()
                    .find(|(k, _)| *k == gav)
                    .map(|(_, t)| t.clone())
                    .ok_or_else(|| "HTTP 404".to_string())
            };
            let child = pom(0, last);
            let result = report(Path::new("/p/app/pom.xml"), &child, &|_| None, Some(&fetch));
            assert_eq!(result.is_ok(), ok, "{last} parents");
        }
    }

    #[test]
    fn offline_names_no_bom_download() {
        let child = format!(
            "<project><groupId>g</groupId><artifactId>app</artifactId><version>1</version>\
             <dependencyManagement><dependencies>{}</dependencies></dependencyManagement>\
             <dependencies>{}</dependencies></project>",
            dep(
                "org.b",
                "bom",
                "<version>${unset}</version><type>pom</type><scope>import</scope>"
            ),
            dep("org.x", "x", ""),
        );
        let (found, issues) = scan(&child, &[]);
        assert!(found.is_empty());
        assert_eq!(issues.len(), 2, "{issues:?}");
        assert!(issues[0].starts_with(
            "org.x:x was not checked because its version is set by a parent POM or BOM outside"
        ));
        let (_, issues, asked) = online(&child, &[]);
        assert!(asked.is_empty());
        assert!(issues[0].starts_with("Coverage: imported BOM org.b:bom:${unset} could not be downloaded from Maven Central (its coordinates use a property Vorda cannot resolve)"));
    }

    #[test]
    fn offline_a_versionless_managed_entry_beside_an_outside_parent_names_the_parent() {
        let child = format!(
            "<project>{}<artifactId>app</artifactId>\
             <dependencyManagement><dependencies>{}</dependencies></dependencyManagement>\
             <dependencies>{}</dependencies></project>",
            parent("org.p", "p", "1"),
            dep("org.x", "x", "<scope>test</scope>"),
            dep("org.x", "x", ""),
        );
        let (_, issues) = scan(&child, &[]);
        assert!(
            issues[1].starts_with(
                "org.x:x was not checked because its version is set by a parent POM or BOM outside"
            ),
            "{issues:?}"
        );
    }

    fn artifact(g: &str, a: &str, v: &str, rest: &str) -> String {
        format!("<project><groupId>{g}</groupId><artifactId>{a}</artifactId><version>{v}</version>{rest}</project>")
    }
    fn uses(list: &[String]) -> String {
        format!("<dependencies>{}</dependencies>", list.concat())
    }
    fn v(version: &str) -> String {
        format!("<version>{version}</version>")
    }

    #[test]
    fn online_resolves_transitive_dependencies_as_maven_does() {
        let exclusions = "<exclusions><exclusion><groupId>org.w</groupId><artifactId>w</artifactId></exclusion>\
             <exclusion><groupId>org.star</groupId><artifactId>*</artifactId></exclusion></exclusions>";
        let root = artifact(
            "x",
            "app",
            "1",
            &format!(
                "<dependencyManagement>{}</dependencyManagement>{}",
                uses(&[
                    dep("org.m", "m", &v("9")),
                    dep("org.q", "q", "<scope>test</scope>")
                ]),
                uses(&[
                    dep("org.a", "a", &v("1")),
                    dep("org.f", "f", &format!("{}{exclusions}", v("1"))),
                    dep("org.t", "t", &format!("{}<scope>test</scope>", v("1"))),
                    dep("org.n", "n", ""),
                ])
            ),
        );
        let a = format!(
            "<project>{}<artifactId>a</artifactId><properties><b.version>2</b.version></properties>\
             <dependencyManagement>{}</dependencyManagement>{}</project>",
            parent("org.a", "a-parent", "1"),
            uses(&[dep("org.d", "d", &v("4"))]),
            uses(&[
                dep("org.b", "b", "<version>${b.version}</version>"),
                dep("org.c", "c", &format!("{}<scope>test</scope>", v("1"))),
                dep("org.p", "p", &format!("{}<scope>provided</scope>", v("1"))),
                dep("org.o", "o", &format!("{}<optional>true</optional>", v("1"))),
                dep("org.d", "d", ""),
                dep("org.e", "e", "<version>${e.version}</version>"),
                dep("org.k", "k", &v("1")),
                dep("org.z", "z", &v("1")),
                dep("org.n", "n", &v("1")),
            ]),
        );
        let a_parent = artifact(
            "org.a",
            "a-parent",
            "1",
            "<properties><e.version>5</e.version></properties>",
        );
        let f = artifact(
            "org.f",
            "f",
            "1",
            &uses(&[
                dep("org.x", "x", &v("2")),
                dep("org.k", "k", &v("2")),
                dep("org.w", "w", &v("1")),
                dep("org.star", "s", &v("1")),
                dep("org.m", "m", &v("1")),
                dep("org.q", "q", &v("1")),
                dep("org.u", "u", "<version>${nope}</version>"),
            ]),
        );
        let b = artifact("org.b", "b", "2", &uses(&[dep("org.x", "x", &v("1"))]));
        let t = artifact(
            "org.t",
            "t",
            "1",
            &uses(&[dep("org.y", "y", &v("1")), dep("org.z", "z", &v("1"))]),
        );
        let mut poms = vec![
            ("org.a:a:1".to_string(), a),
            ("org.a:a-parent:1".to_string(), a_parent),
            ("org.f:f:1".to_string(), f),
            ("org.b:b:2".to_string(), b),
            ("org.t:t:1".to_string(), t),
        ];
        for gav in [
            "org.d:d:4",
            "org.e:e:5",
            "org.k:k:1",
            "org.z:z:1",
            "org.x:x:2",
            "org.m:m:9",
            "org.q:q:1",
            "org.y:y:1",
        ] {
            let p: Vec<&str> = gav.split(':').collect();
            poms.push((gav.to_string(), artifact(p[0], p[1], p[2], "")));
        }
        let poms: Vec<(&str, &str)> = poms.iter().map(|(k, t)| (k.as_str(), t.as_str())).collect();
        let (found, issues, asked) = online(&root, &poms);
        // Nearest wins (x from f at depth 2, not b's at depth 3), the first declaration wins a
        // tie (k), the root's management sets m's version and q's scope, exclusions apply below
        // f, and z is not test only because a's path to it is not.
        assert_eq!(
            found,
            [
                "org.a:a@1",
                "org.f:f@1",
                "org.t:t@1 test",
                "org.b:b@2",
                "org.d:d@4",
                "org.e:e@5",
                "org.k:k@1",
                "org.z:z@1",
                "org.x:x@2",
                "org.m:m@9",
                "org.q:q@1 test",
                "org.y:y@1 test",
            ]
        );
        assert_eq!(
            issues,
            [
                "org.n:n was not checked because pom.xml gives it no version",
                "org.u:u (a dependency of org.f:f:1) was not checked because its version ${nope} uses a property not set in this project",
            ]
        );
        // Test, provided, optional and excluded dependencies of a dependency are never downloaded.
        for skipped in [
            "org.c:",
            "org.p:",
            "org.o:",
            "org.w:",
            "org.star:",
            "org.n:",
        ] {
            assert!(!asked.iter().any(|g| g.starts_with(skipped)), "{asked:?}");
        }
    }

    #[test]
    fn online_root_boms_set_transitive_versions() {
        let root = |bom: &str| {
            artifact(
                "x",
                "app",
                "1",
                &format!(
                    "<dependencyManagement>{}</dependencyManagement>{}",
                    uses(&[dep(
                        "org.bom",
                        bom,
                        "<version>1</version><type>pom</type><scope>import</scope>"
                    )]),
                    uses(&[dep("org.a", "a", &v("1"))])
                ),
            )
        };
        let a = artifact("org.a", "a", "1", &uses(&[dep("org.x", "x", &v("1"))]));
        let bom = artifact(
            "org.bom",
            "bom",
            "1",
            &format!(
                "<dependencyManagement>{}</dependencyManagement>",
                uses(&[dep("org.x", "x", &v("7"))])
            ),
        );
        let x = artifact("org.x", "x", "7", "");
        let poms = [
            ("org.a:a:1", a.as_str()),
            ("org.bom:bom:1", &bom),
            ("org.x:x:7", &x),
        ];
        let (found, issues, _) = online(&root("bom"), &poms);
        assert_eq!(found, ["org.a:a@1", "org.x:x@7"]);
        assert!(issues.is_empty(), "{issues:?}");
        // A BOM that cannot be downloaded could set versions and exclusions below a, so what a
        // depends on is named, never guessed.
        let (found, issues, _) = online(&root("gone"), &poms);
        assert_eq!(found, ["org.a:a@1"]);
        assert_eq!(issues, ["Coverage: Vorda could not read what org.a:a:1 depends on (its dependency management can come from org.bom:gone:1, which could not be downloaded from Maven Central (HTTP 404)), so those transitive dependencies are not checked"]);
    }

    #[test]
    fn online_names_what_it_cannot_resolve_transitively() {
        let root = artifact(
            "x",
            "app",
            "1",
            &uses(&[
                dep("org.gone", "g1", &v("1")),
                dep("org.gone", "g2", &v("1")),
                dep("org.moved", "m", &v("1")),
                dep("org.r", "r", &v("1")),
                dep("org.pr", "pr", &v("1")),
                dep("org.pp", "pp", &v("1")),
                dep("org.pv", "pv", &v("1")),
            ]),
        );
        let on = "<activation><jdk>[9,)</jdk></activation>";
        // A profile that only sets a property no dependency version reads is not named; one
        // that sets a property a version reads through another property is.
        let plugin_only = artifact(
            "org.pp",
            "pp",
            "1",
            &format!("<profiles><profile>{on}<properties><javadoc.opts>x</javadoc.opts></properties></profile></profiles>"),
        );
        let version_read = artifact(
            "org.pv",
            "pv",
            "1",
            &format!(
                "<properties><x.version>1</x.version><lib>${{x.version}}</lib></properties>{}\
                 <profiles><profile>{on}<properties><x.version>2</x.version></properties></profile></profiles>",
                uses(&[dep("org.l", "l", "<version>${lib}</version>")])
            ),
        );
        let moved = artifact(
            "org.moved",
            "m",
            "1",
            "<distributionManagement><relocation><groupId>org.new</groupId></relocation></distributionManagement>",
        );
        let ranged = artifact(
            "org.r",
            "r",
            "1",
            &uses(&[dep("org.x", "x", "<version>[1.0,2.0)</version>")]),
        );
        let profiled = artifact(
            "org.pr",
            "pr",
            "1",
            &format!(
                "<profiles><profile><activation><jdk>[9,)</jdk></activation>{}</profile>\
                 <profile><id>release</id>{}</profile></profiles>",
                uses(&[dep("org.j", "j", &v("1"))]),
                uses(&[dep("org.j", "j", &v("1"))])
            ),
        );
        let (found, issues, _) = online(
            &root,
            &[
                ("org.moved:m:1", &moved),
                ("org.r:r:1", &ranged),
                ("org.pr:pr:1", &profiled),
                ("org.pp:pp:1", &plugin_only),
                ("org.pv:pv:1", &version_read),
            ],
        );
        assert_eq!(
            found,
            [
                "org.gone:g1@1",
                "org.gone:g2@1",
                "org.moved:m@1",
                "org.r:r@1",
                "org.pr:pr@1",
                "org.pp:pp@1",
                "org.pv:pv@1",
                "org.l:l@1"
            ]
        );
        assert_eq!(
            issues,
            [
                "org.x:x (a dependency of org.r:r:1) was not checked because its version [1.0,2.0) is a range, not one version",
                "Coverage: Vorda could not read what org.gone:g1:1, org.gone:g2:1, org.l:l:1 depend on (HTTP 404), so those transitive dependencies are not checked",
                "Coverage: Vorda could not read what org.moved:m:1 depends on (its POM moves it to other coordinates, which Vorda does not follow), so those transitive dependencies are not checked",
                "Coverage: Maven profiles that depend on the JDK, OS or files in 2 downloaded POM(s) (first: org.pr:pr:1) can change transitive dependencies; Vorda does not evaluate them, so coverage is unknown",
            ]
        );
    }

    #[test]
    fn online_transitive_resolution_is_bounded() {
        // A chain c1 -> c2 -> ... : c33 is listed at depth 33 but not read.
        let chain: Vec<(String, String)> = (1..40)
            .map(|n| {
                (
                    format!("org.c:c{n}:1"),
                    artifact(
                        "org.c",
                        &format!("c{n}"),
                        "1",
                        &uses(&[dep("org.c", &format!("c{}", n + 1), &v("1"))]),
                    ),
                )
            })
            .collect();
        let poms: Vec<(&str, &str)> = chain
            .iter()
            .map(|(k, t)| (k.as_str(), t.as_str()))
            .collect();
        let root = artifact("x", "app", "1", &uses(&[dep("org.c", "c1", &v("1"))]));
        let (found, issues, _) = online(&root, &poms);
        assert_eq!(found.len(), 33);
        assert_eq!(found[32], "org.c:c33@1");
        assert_eq!(issues, ["Coverage: Vorda could not read what org.c:c33:1 depends on (it is more than 32 dependencies deep), so those transitive dependencies are not checked"]);
        // One POM with more dependencies than a pom.xml may list.
        let wide = artifact(
            "org.w",
            "w",
            "1",
            &uses(
                &(0..MAX_LISTED + 1)
                    .map(|n| dep("org.n", &format!("n{n}"), &v("1")))
                    .collect::<Vec<_>>(),
            ),
        );
        let root = artifact("x", "app", "1", &uses(&[dep("org.w", "w", &v("1"))]));
        let (found, issues, _) = online(&root, &[("org.w:w:1", &wide)]);
        assert_eq!(found.len(), MAX_LISTED);
        assert_eq!(issues.len(), 2, "{:?}", &issues[..2.min(issues.len())]);
        assert!(issues[0].starts_with("Coverage: Vorda could not read what org.n:n0:1, org.n:n1:1, org.n:n2:1, org.n:n3:1, org.n:n4:1 and 4090 more depend on (HTTP 404)"));
        assert_eq!(issues[1], "Coverage: this pom.xml already lists 4096 packages, so org.n:n4095, org.n:n4096 were not checked");
    }

    #[test]
    fn offline_says_transitive_dependencies_are_not_resolved() {
        let root = artifact("x", "app", "1", &uses(&[dep("org.a", "a", &v("1"))]));
        let (found, issues) = scan(&root, &[]);
        assert_eq!(found, ["org.a:a@1"]);
        assert_eq!(issues, ["Coverage: pom.xml names direct dependencies only; offline scans do not resolve the transitive dependencies Maven adds, so those are not checked (an online scan downloads them from Maven Central)"]);
    }

    #[test]
    fn online_skips_transitive_resolution_when_the_parent_is_unread() {
        let child = format!(
            "<project>{}<artifactId>app</artifactId>{}</project>",
            parent("org.p", "p", "1"),
            uses(&[dep("org.a", "a", &v("1"))])
        );
        let (found, issues, asked) = online(&child, &[]);
        assert_eq!(found, ["org.a:a@1"]);
        assert_eq!(issues[1], "Coverage: the transitive dependencies of this pom.xml were not checked because parent POM org.p:p:1 could not be read, and it can set their versions");
        assert_eq!(asked, ["org.p:p:1"]);
    }

    #[test]
    fn online_turns_on_the_dependency_profiles_maven_would() {
        let profile = |id: &str, activation: &str, g: &str, a: &str| {
            format!(
                "<profile><id>{id}</id><activation>{activation}</activation>{}</profile>",
                uses(&[dep(g, a, &v("1"))])
            )
        };
        let default = "<activeByDefault>true</activeByDefault>";
        let set = "<property><name>cobertura</name></property>";
        let unset = "<property><name>!skip</name></property>";
        // `!skip` is on, so the default profile is off; a property nobody sets is off.
        let j = artifact(
            "org.j",
            "j",
            "1",
            &format!(
                "<profiles>{}{}{}</profiles>",
                profile("default", default, "org.off", "d"),
                profile("cobertura", set, "org.off", "c"),
                profile("neg", unset, "org.on", "n")
            ),
        );
        // Only a default profile and one that is off: the default one is on.
        let k = artifact(
            "org.k",
            "k",
            "1",
            &format!(
                "<properties><x.version>1</x.version></properties>\
                 <profiles>{}{}</profiles>{}",
                profile("default", default, "org.on", "d"),
                profile("cobertura", set, "org.off", "c2"),
                uses(&[dep("org.on", "d", "<version>${x.version}</version>")])
            ),
        );
        let root = artifact(
            "x",
            "app",
            "1",
            &uses(&[dep("org.j", "j", &v("1")), dep("org.k", "k", &v("1"))]),
        );
        let empty_n = artifact("org.on", "n", "1", "");
        let empty_d = artifact("org.on", "d", "1", "");
        let (found, issues, _) = online(
            &root,
            &[
                ("org.j:j:1", &j),
                ("org.k:k:1", &k),
                ("org.on:n:1", &empty_n),
                ("org.on:d:1", &empty_d),
            ],
        );
        assert_eq!(
            found,
            ["org.j:j@1", "org.k:k@1", "org.on:n@1", "org.on:d@1"]
        );
        assert!(issues.is_empty(), "{issues:?}");
    }

    #[test]
    fn online_a_dependency_poms_own_management_excludes_below_it() {
        let excluding = "<exclusions><exclusion><groupId>org.x</groupId><artifactId>x</artifactId></exclusion></exclusions>";
        let a_parent = artifact(
            "org.a",
            "parent",
            "1",
            &format!(
                "<dependencyManagement>{}</dependencyManagement>",
                uses(&[dep("org.c", "c", &format!("{}{excluding}", v("1")))])
            ),
        );
        let a = format!(
            "<project>{}<artifactId>a</artifactId>{}</project>",
            parent("org.a", "parent", "1"),
            uses(&[dep("org.c", "c", "")])
        );
        let c = artifact(
            "org.c",
            "c",
            "1",
            &uses(&[dep("org.x", "x", &v("1")), dep("org.y", "y", &v("1"))]),
        );
        let y = artifact("org.y", "y", "1", "");
        let root = artifact("x", "app", "1", &uses(&[dep("org.a", "a", &v("1"))]));
        let (found, issues, _) = online(
            &root,
            &[
                ("org.a:parent:1", &a_parent),
                ("org.a:a:1", &a),
                ("org.c:c:1", &c),
                ("org.y:y:1", &y),
            ],
        );
        assert_eq!(found, ["org.a:a@1", "org.c:c@1", "org.y:y@1"]);
        assert!(issues.is_empty(), "{issues:?}");
    }

    #[test]
    fn online_root_management_exclusions_apply_to_direct_dependencies() {
        let excluding = "<exclusions><exclusion><groupId>org.lz4</groupId><artifactId>lz4</artifactId></exclusion></exclusions>";
        let root = artifact(
            "x",
            "app",
            "1",
            &format!(
                "<dependencyManagement>{}</dependencyManagement>{}",
                uses(&[dep("org.k", "kafka", &format!("{}{excluding}", v("4")))]),
                uses(&[dep("org.k", "kafka", "<scope>compile</scope>")])
            ),
        );
        let kafka = artifact(
            "org.k",
            "kafka",
            "4",
            &uses(&[
                dep("org.lz4", "lz4", &v("1")),
                dep("org.z", "zstd", &v("1")),
            ]),
        );
        let zstd = artifact("org.z", "zstd", "1", "");
        let (found, issues, _) =
            online(&root, &[("org.k:kafka:4", &kafka), ("org.z:zstd:1", &zstd)]);
        assert_eq!(found, ["org.k:kafka@4", "org.z:zstd@1"]);
        assert!(issues.is_empty(), "{issues:?}");
    }

    fn exclude(g: &str, a: &str) -> String {
        format!("<exclusions><exclusion>{g}{a}</exclusion></exclusions>")
    }

    #[test]
    fn online_reads_exclusions_boms_and_relocations_as_maven_does() {
        let root = artifact(
            "x",
            "app",
            "1",
            &format!(
                "<properties><ex.group>org.x</ex.group></properties>{}",
                uses(&[
                    // A property in an exclusion is expanded; a missing part matches nothing.
                    dep(
                        "org.a",
                        "a",
                        &format!(
                            "{}{}",
                            v("1"),
                            exclude(
                                "<groupId>${ex.group}</groupId>",
                                "<artifactId>x</artifactId>"
                            )
                        )
                    ),
                    dep(
                        "org.b",
                        "b",
                        &format!("{}{}", v("1"), exclude("<groupId>org.y</groupId>", ""))
                    ),
                    dep("org.r", "r", &v("1")),
                ])
            ),
        );
        let a = artifact(
            "org.a",
            "a",
            "1",
            &format!(
                "<dependencyManagement>{}</dependencyManagement>{}",
                uses(&[
                    dep(
                        "org.bom",
                        "bom",
                        "<version>1</version><type>pom</type><scope>import</scope>"
                    ),
                    dep(
                        "org.d",
                        "d",
                        &exclude("<groupId>org.e</groupId>", "<artifactId>e</artifactId>")
                    ),
                ]),
                uses(&[
                    // The BOM makes c test scoped even though a pins its version.
                    dep("org.c", "c", &v("1")),
                    // d declares its own exclusion, so the managed one does not apply.
                    dep(
                        "org.d",
                        "d",
                        &format!(
                            "{}{}",
                            v("1"),
                            exclude("<groupId>org.f</groupId>", "<artifactId>f</artifactId>")
                        )
                    ),
                    dep("org.x", "x", &v("1")),
                ])
            ),
        );
        let bom = artifact(
            "org.bom",
            "bom",
            "1",
            &format!(
                "<dependencyManagement>{}</dependencyManagement>",
                uses(&[dep("org.c", "c", "<scope>test</scope>")])
            ),
        );
        let b = artifact("org.b", "b", "1", &uses(&[dep("org.y", "y", &v("1"))]));
        let d = artifact(
            "org.d",
            "d",
            "1",
            &uses(&[dep("org.e", "e", &v("1")), dep("org.f", "f", &v("1"))]),
        );
        let r = format!("<project>{}<groupId>org.r</groupId><artifactId>r</artifactId><version>1</version></project>", parent("org.rp", "rp", "1"));
        let rp = artifact("org.rp", "rp", "1", "<distributionManagement><relocation><groupId>org.new</groupId></relocation></distributionManagement>");
        let leaf = |g: &str, a: &str| artifact(g, a, "1", "");
        let (y, e) = (leaf("org.y", "y"), leaf("org.e", "e"));
        let (found, issues, _) = online(
            &root,
            &[
                ("org.a:a:1", &a),
                ("org.bom:bom:1", &bom),
                ("org.b:b:1", &b),
                ("org.d:d:1", &d),
                ("org.r:r:1", &r),
                ("org.rp:rp:1", &rp),
                ("org.y:y:1", &y),
                ("org.e:e:1", &e),
            ],
        );
        assert_eq!(
            found,
            [
                "org.a:a@1",
                "org.b:b@1",
                "org.r:r@1",
                "org.d:d@1",
                "org.y:y@1",
                "org.e:e@1"
            ]
        );
        assert_eq!(issues, ["Coverage: Vorda could not read what org.r:r:1 depends on (its parent POM org.rp:rp:1 could not be downloaded (its POM moves it to other coordinates, which Vorda does not follow)), so those transitive dependencies are not checked"]);
    }

    #[test]
    fn online_profiles_and_managed_scopes_as_maven_reads_them() {
        let root = artifact(
            "x",
            "app",
            "1",
            &format!(
                "<dependencyManagement>{}</dependencyManagement>{}",
                uses(&[dep(
                    "org.k",
                    "k",
                    &format!("{}<scope>compile</scope>", v("1"))
                )]),
                uses(&[
                    dep("org.a", "a", &v("1")),
                    dep("org.b", "b", &v("1")),
                    dep("org.t", "t", &format!("{}<scope>test</scope>", v("1"))),
                    dep("org.n", "n", &v("1")),
                ])
            ),
        );
        // A system property such as java.version may be set while Maven reads a dependency.
        let a = artifact(
            "org.a",
            "a",
            "1",
            &format!(
                "<profiles><profile><activation><property><name>java.version</name></property></activation>{}</profile></profiles>",
                uses(&[dep("org.p", "p", &v("1"))])
            ),
        );
        // A JDK profile sets p3, which z's version reads through p1 and p2.
        let b = artifact(
            "org.b",
            "b",
            "1",
            &format!(
                "<properties><p1>${{p2}}</p1><p2>${{p3}}</p2><p3>1</p3></properties><profiles><profile><activation><jdk>21</jdk></activation><properties><p3>2</p3></properties></profile></profiles>{}",
                uses(&[dep("org.z", "z", "<version>${p1}</version>")])
            ),
        );
        let q = dep("org.q", "q", &v("1"));
        // Root management's compile scope keeps k off the test-only list below a test
        // dependency; q is reached first from t but also from n.
        let t = artifact(
            "org.t",
            "t",
            "1",
            &uses(&[
                dep("org.k", "k", &v("1")),
                dep("org.j", "j", &v("1")),
                q.clone(),
            ]),
        );
        let n = artifact("org.n", "n", "1", &uses(&[q]));
        let leaf = |g: &str, a: &str| artifact(g, a, "1", "");
        let (z, k, j, qq) = (
            leaf("org.z", "z"),
            leaf("org.k", "k"),
            leaf("org.j", "j"),
            leaf("org.q", "q"),
        );
        let (found, issues, _) = online(
            &root,
            &[
                ("org.a:a:1", &a),
                ("org.b:b:1", &b),
                ("org.t:t:1", &t),
                ("org.n:n:1", &n),
                ("org.z:z:1", &z),
                ("org.k:k:1", &k),
                ("org.j:j:1", &j),
                ("org.q:q:1", &qq),
            ],
        );
        assert_eq!(
            found,
            [
                "org.a:a@1",
                "org.b:b@1",
                "org.t:t@1 test",
                "org.n:n@1",
                "org.z:z@1",
                "org.k:k@1",
                "org.j:j@1 test",
                "org.q:q@1"
            ]
        );
        assert_eq!(issues, ["Coverage: Maven profiles that depend on the JDK, OS or files in 2 downloaded POM(s) (first: org.a:a:1) can change transitive dependencies; Vorda does not evaluate them, so coverage is unknown"]);
    }

    #[test]
    fn online_reads_modules_of_the_same_build_from_the_project() {
        let aggregator = artifact(
            "g",
            "agg",
            "1",
            "<packaging>pom</packaging><modules><module>app</module><module>lib</module></modules>",
        );
        let app = format!(
            "<project>{}<artifactId>app</artifactId>{}</project>",
            parent("g", "agg", "1"),
            uses(&[dep("g", "lib", "<version>${project.version}</version>")])
        );
        let lib = format!(
            "<project>{}<artifactId>lib</artifactId>{}</project>",
            parent("g", "agg", "1"),
            uses(&[dep("org.x", "x", &v("1"))])
        );
        // The outer POM does not list build/, so it is not part of this build.
        let outer = artifact(
            "g",
            "outer",
            "1",
            "<modules><module>other</module></modules>",
        );
        let read = files(&[
            ("/p/pom.xml", &outer),
            ("/p/build/pom.xml", &aggregator),
            ("/p/build/lib/pom.xml", &lib),
        ]);
        let x = artifact("org.x", "x", "1", "");
        let asked = std::cell::RefCell::new(Vec::new());
        let fetch = |g: &str, a: &str, v: &str| {
            asked.borrow_mut().push(format!("{g}:{a}:{v}"));
            match (g, a) {
                ("org.x", "x") => Ok(x.clone()),
                _ => Err("HTTP 404".to_string()),
            }
        };
        let (deps, issues) =
            report(Path::new("/p/build/app/pom.xml"), &app, &read, Some(&fetch)).unwrap();
        let deps: Vec<String> = deps
            .into_iter()
            .map(|(n, v, _)| format!("{n}@{v}"))
            .collect();
        assert_eq!(deps, ["g:lib@1", "org.x:x@1"]);
        assert!(issues.is_empty(), "{issues:?}");
        assert_eq!(asked.into_inner(), ["org.x:x:1"]);
    }
}
