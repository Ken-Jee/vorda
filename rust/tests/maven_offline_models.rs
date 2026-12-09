//! Offline Maven scans resolve versions as main does: from the pom.xml and the parents it reaches
//! inside the scanned folder through relativePath. They never read the local Maven repository,
//! so a parent or BOM outside the scan leaves its versions unchecked whatever Maven home,
//! settings or cache is in use, and a module the scan does not read is an unchecked row of the
//! POM that lists it. Each test starts from a regression case plus ten variants.

use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

const LIB: &str = "fixture.lib:lib";

fn dep(rest: &str) -> String {
    format!(
        "<dependency><groupId>fixture.lib</groupId><artifactId>lib</artifactId>{rest}</dependency>"
    )
}

fn versioned(version: &str) -> String {
    dep(&format!("<version>{version}</version>"))
}

fn dependencies(entries: &str) -> String {
    format!("<dependencies>{entries}</dependencies>")
}

fn management(entries: &str) -> String {
    format!(
        "<dependencyManagement>{}</dependencyManagement>",
        dependencies(entries)
    )
}

fn import(group: &str, name: &str, version: &str) -> String {
    format!(
        "<dependency><groupId>{group}</groupId><artifactId>{name}</artifactId>\
         <version>{version}</version><type>pom</type><scope>import</scope></dependency>"
    )
}

/// A POM with these coordinates (an empty version leaves `<version>` out) and `body`.
fn pom(group: &str, name: &str, version: &str, body: &str) -> String {
    let version = if version.is_empty() {
        String::new()
    } else {
        format!("<version>{version}</version>")
    };
    format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>{group}</groupId>\
         <artifactId>{name}</artifactId>{version}{body}</project>"
    )
}

fn parent(group: &str, name: &str, version: &str, relative: &str) -> String {
    format!(
        "<parent><groupId>{group}</groupId><artifactId>{name}</artifactId>\
         <version>{version}</version>{relative}</parent>"
    )
}

fn modules(list: &[&str]) -> String {
    let entries: String = list
        .iter()
        .map(|m| format!("<module>{m}</module>"))
        .collect();
    format!("<modules>{entries}</modules>")
}

fn properties(entries: &str) -> String {
    format!("<properties>{entries}</properties>")
}

/// A project declaring `fixture.lib:lib` at `${lib.ver}`, which it sets to `default`.
fn property_project(name: &str, default: &str, extra: &str) -> String {
    pom(
        "org.example",
        name,
        "1",
        &format!(
            "{}{extra}{}",
            properties(&format!("<lib.ver>{default}</lib.ver>")),
            dependencies(&versioned("${lib.ver}"))
        ),
    )
}

/// One layout below `project/`: files (`{fixture}` stands for the fixture folder), folder links
/// (path, target; Unix only), environment,
/// the folder scanned, and `--exclude` folders (which run `scan --offline` instead of
/// `inventory`). The fixture's home folder holds a local Maven repository whose parent and BOM
/// copies would give `fixture.lib:lib` other versions; offline scans never read it.
struct Case<'a> {
    label: &'a str,
    files: Vec<(&'a str, String)>,
    links: Vec<(&'a str, &'a str)>,
    env: Vec<(&'a str, String)>,
    scan: &'a str,
    exclude: Vec<&'a str>,
}

impl<'a> Case<'a> {
    fn new(label: &'a str, files: Vec<(&'a str, String)>) -> Self {
        Case {
            label,
            files,
            links: Vec::new(),
            env: Vec::new(),
            scan: "",
            exclude: Vec::new(),
        }
    }

    #[cfg(unix)]
    fn link(mut self, path: &'a str, target: &'a str) -> Self {
        self.links.push((path, target));
        self
    }

    fn env(mut self, key: &'a str, value: &str) -> Self {
        self.env.push((key, value.to_string()));
        self
    }

    fn scan(mut self, folder: &'a str) -> Self {
        self.scan = folder;
        self
    }

    fn exclude(mut self, folder: &'a str) -> Self {
        self.exclude.push(folder);
        self
    }
}

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

/// Stale copies in the default local repository and in a second home's: parents and BOMs that
/// would set `fixture.lib:lib` (and the version a reader of them would report).
fn caches(fixture: &Path) {
    let parent = pom(
        "org.corp",
        "corp",
        "1",
        &format!(
            "<packaging>pom</packaging>{}{}<profiles><profile><id>d</id><activation>\
             <activeByDefault>true</activeByDefault></activation>{}</profile></profiles>",
            dependencies(&versioned("3.14.0")),
            management(&versioned("3.14.0")),
            dependencies(&versioned("3.18.0"))
        ),
    );
    let bom = |version: &str| {
        pom(
            "org.example",
            "platform",
            "1",
            &format!(
                "<packaging>pom</packaging>{}",
                management(&versioned(version))
            ),
        )
    };
    for (home, version) in [("home", "9.0.0"), ("second", "3.14.0")] {
        let repo = fixture.join(home).join(".m2/repository");
        write(
            &repo.join("org/corp/corp/1/corp-1.pom"),
            &parent.replace("3.14.0", version),
        );
        write(
            &repo.join("org/example/platform/1/platform-1.pom"),
            &bom(version),
        );
    }
}

/// Runs `case` and returns the result and the fixture, whose `project/` holds the files.
fn run(case: &Case) -> (Value, tempfile::TempDir) {
    let fixture = tempfile::tempdir().unwrap();
    let base = fixture.path().to_string_lossy().to_string();
    let project = fixture.path().join("project");
    caches(fixture.path());
    for (path, text) in &case.files {
        write(&project.join(path), &text.replace("{fixture}", &base));
    }
    #[cfg(unix)]
    for (path, target) in &case.links {
        std::os::unix::fs::symlink(target, project.join(path)).unwrap();
    }
    let root = project.join(case.scan);
    fs::create_dir_all(&root).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_vorda"));
    command
        .env("HOME", fixture.path().join("home"))
        .env("USERPROFILE", fixture.path().join("home"))
        .env_remove("VORDA_ADVISORIES")
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("HTTP_PROXY", "http://127.0.0.1:9")
        .env("NO_PROXY", "");
    for key in [
        "MAVEN_ARGS",
        "MAVEN_OPTS",
        "MAVEN_HOME",
        "M2_HOME",
        "VORDA_MAVEN_REPOSITORY",
    ] {
        command.env_remove(key);
    }
    for (key, value) in &case.env {
        command.env(key, value.replace("{fixture}", &base));
    }
    command.arg("--state").arg(fixture.path().join("state"));
    if case.exclude.is_empty() {
        command.args(["inventory", "--root"]).arg(&root);
    } else {
        command
            .args(["scan", "--offline", "--json", "--root"])
            .arg(&root);
        for folder in &case.exclude {
            command.arg("--exclude").arg(project.join(folder));
        }
    }
    let output = command.output().unwrap();
    let result = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "{}: {e}: {}",
            case.label,
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (result, fixture)
}

fn project(fixture: &tempfile::TempDir) -> PathBuf {
    fixture.path().join("project")
}

/// The versions listed for `fixture.lib:lib` in `pom`.
fn versions(report: &Value, pom: &Path) -> Vec<String> {
    report["packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["name"] == LIB && p["path"] == pom.to_string_lossy().as_ref())
        .map(|p| p["version"].as_str().unwrap().to_string())
        .collect()
}

/// The unchecked rows of `pom`.
fn rows(report: &Value, pom: &Path) -> Vec<String> {
    let pom = pom.to_string_lossy();
    report["errors"]
        .as_array()
        .unwrap()
        .iter()
        // `inventory` lists rows as text, `scan` as objects with the text under `error`.
        .filter_map(|row| row.as_str().or(row["error"].as_str()))
        .filter(|row| row.starts_with(pom.as_ref()))
        .map(str::to_string)
        .collect()
}

/// `case` lists `fixture.lib:lib` in `pom` at no version, and an unchecked row of `pom` (which
/// leaves the scan unknown, exit 2) contains each of `needles`.
fn unchecked(case: Case, pom: &str, needles: &[&str]) {
    let (report, fixture) = run(&case);
    let project = project(&fixture);
    let pom = project.join(pom);
    assert_eq!(
        versions(&report, &pom),
        Vec::<String>::new(),
        "{}: {report}",
        case.label
    );
    let rows = rows(&report, &pom);
    assert!(
        rows.iter()
            .any(|row| needles.iter().all(|n| row.contains(n))),
        "{}: wanted a row of {} with {needles:?}: {rows:#?}",
        case.label,
        pom.display()
    );
}

/// `case` lists `fixture.lib:lib` in `pom` at exactly `version`, with no unchecked row for it.
fn checked(case: Case, pom: &str, version: &str) {
    let (report, fixture) = run(&case);
    let project = project(&fixture);
    let pom = project.join(pom);
    assert_eq!(
        versions(&report, &pom),
        [version],
        "{}: {report}",
        case.label
    );
    let rows = rows(&report, &pom);
    assert!(
        !rows
            .iter()
            .any(|row| row.contains(&format!("{LIB} was not checked"))),
        "{}: {rows:#?}",
        case.label
    );
}

/// Another Maven home or settings file must not turn a vulnerable build into a clean
/// scan through the local repository. No local repository is read, so a child of an outside
/// parent is never clean, and a version the POM sets itself is listed as on main.
#[test]
fn offline_maven_never_reads_the_local_repository() {
    // `child` inherits org.corp:corp:1 and declares nothing; `own` uses its own property.
    let layout = |relative: &str, extra: Vec<(&'static str, String)>| {
        let mut files = vec![
            (
                "child/pom.xml",
                pom(
                    "org.example",
                    "child",
                    "1",
                    &parent("org.corp", "corp", "1", relative),
                ),
            ),
            ("own/pom.xml", property_project("own", "3.18.0", "")),
        ];
        files.extend(extra);
        files
    };
    let empty = "<relativePath/>";
    let second = "{fixture}/second";
    let settings = |at: &'static str| {
        (at, "<settings><localRepository>{fixture}/second/.m2/repository</localRepository></settings>".to_string())
    };
    #[rustfmt::skip]
    let cases = vec![
        Case::new("jvm.config user.home (review)", layout(empty, vec![(".mvn/jvm.config", format!("-Duser.home={second}"))])),
        Case::new("MAVEN_ARGS -s", layout(empty, vec![settings("s.xml")])).env("MAVEN_ARGS", "-s {fixture}/project/s.xml"),
        Case::new("MAVEN_ARGS --settings=", layout(empty, vec![settings("s.xml")])).env("MAVEN_ARGS", "--settings={fixture}/project/s.xml"),
        Case::new("maven.config -s", layout(empty, vec![settings("s.xml"), (".mvn/maven.config", "-s s.xml".into())])),
        Case::new("MAVEN_OPTS user.home", layout(empty, Vec::new())).env("MAVEN_OPTS", "-Duser.home={fixture}/second"),
        Case::new("MAVEN_HOME settings", layout(empty, vec![settings("maven/conf/settings.xml")])).env("MAVEN_HOME", "{fixture}/project/maven"),
        Case::new("another home folder's cache", layout(empty, Vec::new())).env("HOME", "{fixture}/second"),
        Case::new("jvm.config maven.repo.local", layout(empty, vec![(".mvn/jvm.config", "-Dmaven.repo.local={fixture}/second/.m2/repository".into())])),
        Case::new("VORDA_MAVEN_REPOSITORY", layout(empty, Vec::new())).env("VORDA_MAVEN_REPOSITORY", "{fixture}/second/.m2/repository"),
        Case::new("default cache, no settings", layout(empty, Vec::new())),
        Case::new("default relativePath, no file there", layout("", Vec::new())),
        Case::new("relativePath to another project", layout("<relativePath>../own</relativePath>", Vec::new())),
    ];
    for case in cases {
        let label = case.label;
        let (report, fixture) = run(&case);
        let project = project(&fixture);
        let child = project.join("child/pom.xml");
        assert!(
            report["packages"]
                .as_array()
                .unwrap()
                .iter()
                .all(|p| p["path"] != child.to_string_lossy().as_ref()),
            "{label}: {report}"
        );
        assert!(
            rows(&report, &child).iter().any(|r| r.contains("parent POM org.corp:corp:1 is not inside the scanned project")),
            "{label}: {report}"
        );
        assert_eq!(
            versions(&report, &project.join("own/pom.xml")),
            ["3.18.0"],
            "{label}: {report}"
        );
    }
}

/// A module the root lists, but the scan does not read, must not disappear from an
/// otherwise clean scan. It is now an unchecked row of the POM that lists it.
#[test]
fn offline_maven_names_listed_modules_the_scan_does_not_read() {
    let root = |list: &str, extra: &str| {
        pom(
            "org.example",
            "root",
            "1",
            &format!("<packaging>pom</packaging>{extra}{list}"),
        )
    };
    let live = pom(
        "org.example",
        "live",
        "1",
        &dependencies(&versioned("3.14.0")),
    );
    #[rustfmt::skip]
    let cases: Vec<(Case, &str, &str)> = vec![
        (Case::new("named descriptor (review)", vec![("pom.xml", root(&modules(&["services/live.xml"]), "")), ("services/live.xml", live.clone())]), "pom.xml", "services/live.xml is a POM file not named pom.xml"),
        (Case::new("property-expanded descriptor", vec![("pom.xml", root(&modules(&["${svc}"]), &properties("<svc>services/live.xml</svc>"))), ("services/live.xml", live.clone())]), "pom.xml", "its path uses a property"),
        (Case::new("property folder that is scanned", vec![("pom.xml", root(&modules(&["${svc}"]), &properties("<svc>services</svc>"))), ("services/pom.xml", live.clone())]), "pom.xml", "its path uses a property"),
        (Case::new(".pom descriptor", vec![("pom.xml", root(&modules(&["services/live.pom"]), "")), ("services/live.pom", live.clone())]), "pom.xml", "services/live.pom is a POM file not named pom.xml"),
        (Case::new("profile module", vec![("pom.xml", root("", &format!("<profiles><profile><id>p</id>{}</profile></profiles>", modules(&["alt.xml"])))), ("alt.xml", live.clone())]), "pom.xml", "alt.xml is a POM file not named pom.xml"),
        (Case::new("module outside the scanned folder", vec![("build/pom.xml", root(&modules(&["../svc"]), "")), ("svc/pom.xml", live.clone())]).scan("build"), "build/pom.xml", "outside the scanned folder"),
        (Case::new("excluded module", vec![("pom.xml", root(&modules(&["svc"]), "")), ("svc/pom.xml", live.clone())]).exclude("svc"), "pom.xml", "excluded from the scan"),
        (Case::new("nested aggregator", vec![("pom.xml", root(&modules(&["mid"]), "")), ("mid/pom.xml", root(&modules(&["x/live.xml"]), "")), ("mid/x/live.xml", live.clone())]), "mid/pom.xml", "mid/x/live.xml is a POM file not named pom.xml"),
        (Case::new("backslash path", vec![("pom.xml", root(&modules(&["services\\live.xml"]), "")), ("services/live.xml", live.clone())]), "pom.xml", "services/live.xml is a POM file"),
        (Case::new("dot-slash path", vec![("pom.xml", root(&modules(&["./services/live.xml"]), "")), ("services/live.xml", live.clone())]), "pom.xml", "services/live.xml is a POM file"),
        (Case::new("other letter case", vec![("pom.xml", root(&modules(&["svc/Pom.xml"]), "")), ("svc/Pom.xml", live.clone())]), "pom.xml", "svc/Pom.xml is a POM file not named pom.xml"),
        (Case::new("basedir property", vec![("pom.xml", root(&modules(&["${project.basedir}/svc"]), "")), ("svc/pom.xml", live.clone())]), "pom.xml", "its path uses a property"),
        // Maven reads a listed path that is not a folder as the POM itself, whatever its name,
        // and joins a leading `/` under the listing POM's folder.
        (Case::new("file with no extension", vec![("pom.xml", root(&modules(&["services/live"]), "")), ("services/live", live.clone())]), "pom.xml", "services/live is a POM file not named pom.xml"),
        (Case::new("file with another extension", vec![("pom.xml", root(&modules(&["services/live.txt"]), "")), ("services/live.txt", live.clone())]), "pom.xml", "services/live.txt is a POM file not named pom.xml"),
        (Case::new("file with a second extension", vec![("pom.xml", root(&modules(&["services/live.xml.orig"]), "")), ("services/live.xml.orig", live.clone())]), "pom.xml", "services/live.xml.orig is a POM file not named pom.xml"),
        (Case::new("leading slash", vec![("pom.xml", root(&modules(&["/services/live.xml"]), "")), ("services/live.xml", live.clone())]), "pom.xml", "services/live.xml is a POM file not named pom.xml"),
        (Case::new("leading slash, no extension", vec![("pom.xml", root(&modules(&["//services/live"]), "")), ("services/live", live.clone())]), "pom.xml", "services/live is a POM file not named pom.xml"),
        (Case::new("leading slash, excluded folder", vec![("pom.xml", root(&modules(&["/svc"]), "")), ("svc/pom.xml", live.clone())]).exclude("svc"), "pom.xml", "svc/pom.xml is excluded from the scan"),
        (Case::new("nested file with no extension", vec![("pom.xml", root(&modules(&["mid"]), "")), ("mid/pom.xml", root(&modules(&["../services/live"]), "")), ("services/live", live.clone())]), "mid/pom.xml", "services/live is a POM file not named pom.xml"),
    ];
    // Every case runs, and the failure lists each one that went wrong.
    let mut failed: Vec<(String, String)> = Vec::new();
    for (case, at, why) in cases {
        let (report, fixture) = run(&case);
        let project = project(&fixture);
        if !rows(&report, &project.join(at)).iter().any(|r| {
            r.contains("Maven module") && r.contains("was not checked because") && r.contains(why)
        }) {
            failed.push((case.label.to_string(), report.to_string()));
        }
    }
    // Controls: literal modules the scan reads (a folder means its pom.xml, whatever the folder
    // is called, and a leading `/` stays under the listing folder), and modules that do not
    // exist (Maven fails, as for a missing file with any name).
    #[rustfmt::skip]
    let controls = [
        ("scanned module", "svc", "svc"),
        ("missing module", "gone", "svc"),
        ("missing file with no extension", "services/gone", "svc"),
        ("leading slash folder", "/svc", "svc"),
        ("trailing slash folder", "svc/", "svc"),
        ("folder named like a POM file", "api.pom", "api.pom"),
        ("folder named like an XML file", "api.xml", "api.xml"),
        ("leading slash folder named like a file", "/api.pom", "api.pom"),
    ];
    for (label, list, folder) in controls {
        let module = format!("{folder}/pom.xml");
        let case = Case::new(
            label,
            vec![
                ("pom.xml", root(&modules(&[list]), "")),
                (module.as_str(), live.clone()),
            ],
        );
        let (report, fixture) = run(&case);
        let project = project(&fixture);
        if !rows(&report, &project.join("pom.xml")).is_empty()
            || versions(&report, &project.join(&module)) != ["3.14.0"]
        {
            failed.push((label.to_string(), report.to_string()));
        }
    }
    // A module reached through a link to a folder the scan checks is checked.
    #[cfg(unix)]
    {
        let case = Case::new(
            "module through a link to a checked folder",
            vec![
                ("pom.xml", root(&modules(&["link/svc"]), "")),
                ("real/svc/pom.xml", live.clone()),
            ],
        )
        .link("link", "real");
        let (report, fixture) = run(&case);
        let project = project(&fixture);
        if !rows(&report, &project.join("pom.xml")).is_empty()
            || versions(&report, &project.join("real/svc/pom.xml")) != ["3.14.0"]
        {
            failed.push((case.label.to_string(), report.to_string()));
        }
    }
    // Maven 3.9.9 tests `link/../live` through the link but reads `live` as written, which is
    // missing, so it stops: not named, like any missing module.
    #[cfg(unix)]
    {
        let case = Case::new(
            "dot-dot after a link",
            vec![
                ("pom.xml", root(&modules(&["link/../live"]), "")),
                ("deep/inner/keep", String::new()),
                ("deep/live", live.clone()),
            ],
        )
        .link("link", "deep/inner");
        let (report, fixture) = run(&case);
        if !rows(&report, &project(&fixture).join("pom.xml")).is_empty() {
            failed.push((case.label.to_string(), report.to_string()));
        }
    }
    let labels: Vec<_> = failed.iter().map(|(label, _)| label.as_str()).collect();
    assert!(failed.is_empty(), "failed: {labels:?}\n{failed:#?}");
}

/// A reactor BOM must not be replaced by a stale copy in the local repository.
/// Offline scans read no imported BOM, inside the scan or out.
#[test]
fn offline_maven_leaves_versions_from_imported_boms_unchecked() {
    let platform = |version: &str| {
        pom(
            "org.example",
            "platform",
            "1",
            &format!(
                "<packaging>pom</packaging>{}",
                management(&versioned(version))
            ),
        )
    };
    let service = |imports: &str, lib: &str, extra: &str| {
        pom(
            "org.example",
            "service",
            "1",
            &format!("{extra}{}{}", management(imports), dependencies(lib)),
        )
    };
    let bom = import("org.example", "platform", "1");
    let plain = service(&bom, &dep(""), "");
    let root = |list: &[&str]| {
        pom(
            "org.example",
            "root",
            "1",
            &format!("<packaging>pom</packaging>{}", modules(list)),
        )
    };
    let tree = |svc: String, version: &str| {
        vec![
            ("pom.xml", root(&["platform", "service"])),
            ("platform/pom.xml", platform(version)),
            ("service/pom.xml", svc),
        ]
    };
    let why = "its version is set by a parent POM or BOM outside the scanned project";
    #[rustfmt::skip]
    let cases = vec![
        Case::new("scan only the service (review)", tree(plain.clone(), "3.14.0")).scan("service"),
        Case::new("versions exchanged", tree(plain.clone(), "3.18.0")).scan("service"),
        Case::new("root with the platform excluded", tree(plain.clone(), "3.14.0")).exclude("platform"),
        Case::new("whole tree", tree(plain.clone(), "3.14.0")),
        Case::new("root lists platform/bom.xml", vec![("pom.xml", root(&["platform/bom.xml", "service"])), ("platform/bom.xml", platform("3.14.0")), ("service/pom.xml", plain.clone())]),
        Case::new("BOM version from an own property", tree(service(&import("org.example", "platform", "${p.ver}"), &dep(""), &properties("<p.ver>1</p.ver>")), "3.14.0")),
        Case::new("two BOMs", tree(service(&format!("{}{bom}", import("org.other", "first", "2")), &dep(""), ""), "3.14.0")),
        Case::new("VORDA_MAVEN_REPOSITORY holds the BOM", tree(plain.clone(), "3.14.0")).scan("service").env("VORDA_MAVEN_REPOSITORY", "{fixture}/second/.m2/repository"),
        Case::new("test scope, no version", tree(service(&bom, &dep("<scope>test</scope>"), ""), "3.14.0")),
        Case::new("classifier, no version", tree(service(&bom, &dep("<classifier>tests</classifier>"), ""), "3.14.0")),
        Case::new("own management for another package", tree(service(&format!("{}{bom}", "<dependency><groupId>o</groupId><artifactId>x</artifactId><version>1</version></dependency>"), &dep(""), ""), "3.14.0")),
        Case::new("own management for another classifier", tree(service(&format!("{}{bom}", dep("<version>3.18.0</version><classifier>tests</classifier>")), &dep(""), ""), "3.14.0")),
    ];
    for case in cases {
        unchecked(case, "service/pom.xml", &[LIB, why]);
    }
    // The project's own management wins over every BOM, as in Maven.
    checked(
        Case::new(
            "own management",
            tree(
                service(&format!("{bom}{}", versioned("3.14.0")), &dep(""), ""),
                "3.18.0",
            ),
        ),
        "service/pom.xml",
        "3.14.0",
    );
}

/// An active-by-default profile in a cached parent must not invert the child's
/// advisory. An outside parent is not read, so what it sets or adds stays unchecked.
#[test]
fn offline_maven_leaves_what_an_outside_parent_sets_unchecked() {
    let corp = parent("org.corp", "corp", "1", "<relativePath/>");
    let child = |body: &str| pom("org.example", "child", "1", &format!("{corp}{body}"));
    const PARENT: &str = "parent POM org.corp:corp:1 is not inside the scanned project";
    const SET: &str = "its version is set by a parent POM or BOM outside the scanned project";
    #[rustfmt::skip]
    let cases: Vec<(Case, &[&str])> = vec![
        (Case::new("child declares nothing (review)", vec![("child/pom.xml", child(""))]), &[PARENT]),
        (Case::new("versions exchanged in the cache", vec![("child/pom.xml", child(""))]).env("HOME", "{fixture}/second"), &[PARENT]),
        (Case::new("versionless child", vec![("child/pom.xml", child(&dependencies(&dep(""))))]), &[LIB, SET]),
        (Case::new("versionless child, second cache", vec![("child/pom.xml", child(&dependencies(&dep(""))))]).env("VORDA_MAVEN_REPOSITORY", "{fixture}/second/.m2/repository"), &[LIB, SET]),
        (Case::new("versionless test-scoped child", vec![("child/pom.xml", child(&dependencies(&dep("<scope>test</scope>"))))]), &[LIB, SET]),
        (Case::new("versionless child with classifier", vec![("child/pom.xml", child(&dependencies(&dep("<classifier>tests</classifier>"))))]), &[LIB, SET]),
        (Case::new("child uses a parent property", vec![("child/pom.xml", child(&dependencies(&versioned("${lib.ver}"))))]), &[LIB, "uses a property not set in this project"]),
        (Case::new("default relativePath, no file", vec![("child/pom.xml", pom("org.example", "child", "1", &format!("{}{}", parent("org.corp", "corp", "1", ""), dependencies(&dep("")))))]), &[LIB, SET]),
        (Case::new("relativePath to a non-matching POM", vec![("pom.xml", pom("org.other", "corp", "1", "")), ("child/pom.xml", pom("org.example", "child", "1", &format!("{}{}", parent("org.corp", "corp", "1", ""), dependencies(&dep("")))))]), &[LIB, SET]),
        (Case::new("profile in the child", vec![("child/pom.xml", child(&format!("<profiles><profile><id>p</id>{}</profile></profiles>", dependencies(&versioned("3.18.0")))))]), &[PARENT]),
        (Case::new("child with settings selecting a profile", vec![("child/pom.xml", child("")), (".mvn/maven.config", "-P d".into())]), &[PARENT]),
    ];
    for (case, needles) in cases {
        let label = case.label;
        let (report, fixture) = run(&case);
        let at = project(&fixture).join("child/pom.xml");
        assert_eq!(
            versions(&report, &at),
            Vec::<String>::new(),
            "{label}: {report}"
        );
        assert!(
            rows(&report, &at)
                .iter()
                .any(|r| needles.iter().all(|n| r.contains(n))),
            "{label}: {needles:?} {:#?}",
            rows(&report, &at)
        );
    }
    // A child's own literal version wins over its parent.
    checked(
        Case::new(
            "child literal",
            vec![("child/pom.xml", child(&dependencies(&versioned("3.18.0"))))],
        ),
        "child/pom.xml",
        "3.18.0",
    );
}
