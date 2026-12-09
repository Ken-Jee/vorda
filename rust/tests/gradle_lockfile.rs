// Gradle: `gradle.lockfile` and `buildscript-gradle.lockfile` are read as Maven packages, the
// way osv-scanner reads them. A Gradle build file without its lockfile is unknown, never clean.
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};
use vorda::{
    scanner::feeds::{KEV, OSV},
    store::{identity, now},
};

const HEADER: &str = "# This is a Gradle generated file for dependency locking.\n# Manual edits can break the build and are not advised.\n# This file is expected to be part of source control.\n";

fn write(root: &Path, files: &[(&str, &str)]) {
    for (name, text) in files {
        let path = root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
}

fn inventory(root: &Path) -> (i32, Value) {
    let state = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .arg("--state")
        .arg(state.path())
        .args(["inventory", "--root"])
        .arg(root)
        .output()
        .unwrap();
    let value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&output.stderr)));
    (output.status.code().unwrap(), value)
}

fn packages(result: &Value) -> Vec<(String, String, String, String)> {
    let mut out: Vec<_> = result["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            let s = |k: &str| p[k].as_str().unwrap_or_default().to_owned();
            (s("ecosystem"), s("name"), s("version"), s("scope"))
        })
        .collect();
    out.sort();
    out
}

fn maven(name: &str, version: &str, scope: &str) -> (String, String, String, String) {
    ("Maven".into(), name.into(), version.into(), scope.into())
}

/// An online scan whose only answers are cached: OSV is asked exactly `query`, with every
/// network route dead, so a finished scan proves those are the packages Vorda asked about.
fn online_scan(root: &Path, query: Value) -> (i32, Value) {
    let state = tempfile::tempdir().unwrap();
    let cache = state.path().join("cache");
    fs::create_dir(&cache).unwrap();
    let results: Vec<Value> = query["queries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|_| json!({}))
        .collect();
    for (url, body, data) in [
        (KEV.to_string(), Value::Null, json!({"vulnerabilities":[]})),
        (
            format!("{OSV}/querybatch"),
            query,
            json!({ "results": results }),
        ),
    ] {
        fs::write(
            cache.join(format!("{}.json", identity(&json!([url, body])).unwrap())),
            json!({"source_url":url,"checked":now(),"data":data}).to_string(),
        )
        .unwrap();
    }
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .env("VORDA_ADVISORIES", "online")
        .env("HTTPS_PROXY", "http://localhost:9")
        .env("HTTP_PROXY", "http://localhost:9")
        .env("NO_PROXY", "")
        .arg("--state")
        .arg(state.path())
        .args(["scan", "--json", "--root"])
        .arg(root)
        .output()
        .unwrap();
    let result = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&output.stderr)));
    (output.status.code().unwrap(), result)
}

fn errors(result: &Value) -> String {
    result["errors"].to_string()
}

#[test]
fn a_gradle_lockfile_lists_its_resolved_versions_as_maven_packages() {
    let root = tempfile::tempdir().unwrap();
    let lock = format!(
        "{HEADER}com.google.guava:guava:31.1-jre=compileClasspath,runtimeClasspath\n\
         org.apache.logging.log4j:log4j-core:2.14.1=runtimeClasspath\n\
         junit:junit:4.12=testCompileClasspath,testRuntimeClasspath\n\
         empty=annotationProcessor\n"
    );
    write(
        root.path(),
        &[
            ("build.gradle", "plugins { id 'java' }\n"),
            ("settings.gradle", "rootProject.name = 'example'\n"),
            ("gradle/libs.versions.toml", "[libraries]\n"),
            ("gradle.lockfile", &lock),
        ],
    );
    let (exit, result) = inventory(root.path());
    assert_eq!(exit, 0, "{result}");
    assert_eq!(result["status"], "complete", "{result}");
    // A dependency only test configurations resolve is test-only, as in a pom's test scope.
    assert_eq!(
        packages(&result),
        [
            maven("com.google.guava:guava", "31.1-jre", "reachable-unknown"),
            maven("junit:junit", "4.12", "likely-dev-only"),
            maven(
                "org.apache.logging.log4j:log4j-core",
                "2.14.1",
                "reachable-unknown"
            ),
        ],
        "{result}"
    );
}

#[test]
fn the_buildscript_lockfile_is_read_too() {
    let root = tempfile::tempdir().unwrap();
    write(
        root.path(),
        &[
            ("build.gradle", "plugins { id 'java' }\n"),
            ("gradle.lockfile", &format!("{HEADER}empty=\n")),
            (
                "buildscript-gradle.lockfile",
                &format!("{HEADER}org.yaml:snakeyaml:1.33=classpath\nempty=\n"),
            ),
        ],
    );
    let (exit, result) = inventory(root.path());
    assert_eq!(exit, 0, "{result}");
    assert_eq!(
        packages(&result),
        [maven("org.yaml:snakeyaml", "1.33", "reachable-unknown")],
        "{result}"
    );
}

#[test]
fn an_online_scan_asks_osv_about_each_locked_maven_coordinate() {
    let root = tempfile::tempdir().unwrap();
    write(
        root.path(),
        &[
            ("build.gradle.kts", "plugins { java }\n"),
            (
                "gradle.lockfile",
                &format!("{HEADER}org.yaml:snakeyaml:1.33=runtimeClasspath\nempty=\n"),
            ),
        ],
    );
    let query = json!({"queries":[{"package":{"name":"org.yaml:snakeyaml","ecosystem":"Maven"},"version":"1.33"}]});
    let (exit, result) = online_scan(root.path(), query);
    assert_eq!(exit, 0, "{result}");
    assert_eq!(result["status"], "no-known-findings", "{result}");
}

#[test]
fn a_line_that_is_not_group_artifact_version_is_named_and_coverage_is_unknown() {
    let root = tempfile::tempdir().unwrap();
    write(
        root.path(),
        &[(
            "gradle.lockfile",
            &format!(
                "{HEADER}org.yaml:snakeyaml:1.33=runtimeClasspath\norg.example:broken=runtimeClasspath\norg.example:unlocked:1.0\nempty=\n"
            ),
        )],
    );
    let (exit, result) = inventory(root.path());
    assert_eq!(exit, 2, "{result}");
    assert_eq!(result["status"], "unknown", "{result}");
    // Gradle writes `=configurations` on every entry; a line without one is not Gradle's.
    for line in ["org.example:broken", "org.example:unlocked:1.0"] {
        assert!(errors(&result).contains(line), "{line}: {result}");
    }
    assert_eq!(
        packages(&result),
        [maven("org.yaml:snakeyaml", "1.33", "reachable-unknown")],
        "{result}"
    );
}

#[test]
fn a_lockfile_gradle_wrote_with_no_dependencies_is_complete_but_a_blank_one_is_unknown() {
    let root = tempfile::tempdir().unwrap();
    write(
        root.path(),
        &[
            ("build.gradle", "plugins { id 'java' }\n"),
            (
                "gradle.lockfile",
                &format!("{HEADER}empty=compileClasspath,runtimeClasspath\n"),
            ),
        ],
    );
    let (exit, result) = inventory(root.path());
    assert_eq!(exit, 0, "{result}");
    assert_eq!(result["status"], "complete", "{result}");
    assert_eq!(packages(&result), []);

    for text in ["", HEADER] {
        let root = tempfile::tempdir().unwrap();
        write(root.path(), &[("gradle.lockfile", text)]);
        let (exit, result) = inventory(root.path());
        assert_eq!(exit, 2, "{text:?} {result}");
        assert!(errors(&result).contains("gradle.lockfile"), "{result}");
    }
}

#[test]
fn a_gradle_build_without_its_own_lockfile_is_unknown_and_names_the_command() {
    for (files, unread) in [
        (
            vec![("build.gradle.kts", "plugins { java }\n")],
            "build.gradle.kts",
        ),
        (
            vec![("build.gradle", "plugins { id 'java' }\n")],
            "build.gradle",
        ),
        // Gradle locks each project separately: the root's lockfile does not cover a subproject.
        (
            vec![
                ("build.gradle", "plugins { id 'java' }\n"),
                ("gradle.lockfile", "empty=\n"),
                ("app/build.gradle", "plugins { id 'java' }\n"),
            ],
            "build.gradle",
        ),
    ] {
        let root = tempfile::tempdir().unwrap();
        write(root.path(), &files);
        let (exit, result) = inventory(root.path());
        assert_eq!(exit, 2, "{result}");
        assert_eq!(result["status"], "unknown", "{result}");
        let errors = errors(&result);
        // The error is about the unlocked file itself (`app/build.gradle` in the last case).
        let file = files.last().unwrap().0;
        let named = result["errors"].as_array().unwrap().iter().any(|e| {
            e.as_str().is_some_and(|e| {
                e.replace('\\', "/").contains(&format!(
                    "/{file}: No supported lockfile found for {unread}"
                ))
            })
        });
        assert!(
            named && errors.contains("gradle.lockfile") && errors.contains("--write-locks"),
            "{result}"
        );
    }
}

#[test]
fn gradle_lockfiles_vorda_does_not_read_are_named_not_ignored() {
    for name in ["settings-gradle.lockfile", "Gradle.lockfile"] {
        let root = tempfile::tempdir().unwrap();
        write(
            root.path(),
            &[(
                name,
                &format!("{HEADER}org.yaml:snakeyaml:1.33=classpath\nempty=\n"),
            )],
        );
        let (exit, result) = inventory(root.path());
        assert_eq!(exit, 2, "{name}: {result}");
        assert!(
            errors(&result).contains(&format!("({name}); it is not supported")),
            "{name}: {result}"
        );
    }
}
