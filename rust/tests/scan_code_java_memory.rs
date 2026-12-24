//! Small Java files that repeat long names must not make a scan use much more memory than they
//! take themselves.
#![cfg(target_os = "linux")]

use serde_json::Value;
use std::{fs, process::Command};

const HTTP: &str = "import javax.servlet.http.*;\n";

/// Scans the files with little address space, and returns the files that got a note about a
/// limit on following calls. Nothing else may be reported.
fn limited(case: &str, files: &[(String, String)]) -> Vec<String> {
    let temp = tempfile::tempdir().unwrap();
    for (path, source) in files {
        fs::write(temp.path().join(path), source).unwrap();
    }
    let output = Command::new("sh")
        .current_dir(temp.path())
        .args(["-c", "ulimit -v 400000 && exec \"$0\" scan-code --json"])
        .arg(env!("CARGO_BIN_EXE_vorda"))
        .output()
        .unwrap();
    let result: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!("{case}: {error}: {stderr}")
    });
    assert_eq!(result["files_scanned"], files.len(), "{case}");
    assert_eq!(result["findings"].as_array().unwrap().len(), 0, "{case}");
    let errors = result["errors"].as_array().unwrap().iter();
    errors
        .map(|error| {
            let text = error["error"].as_str().unwrap();
            assert!(text.contains("into other files reached a limit"), "{text}");
            error["path"].as_str().unwrap().to_string()
        })
        .collect()
}

/// A class with `count` calls, 60 to a method, that each pass request input.
fn calls(name: &str, count: usize, call: impl Fn(usize) -> String) -> String {
    let methods: String = (0..count / 60)
        .map(|method| {
            let calls: String = (0..60).map(|at| call(method * 60 + at)).collect();
            format!("void m{method}(HttpServletRequest r) {{ String p = r.getParameter(\"p\"); {calls} }}\n")
        })
        .collect();
    format!("class {name} {{\n{methods}}}\n")
}

#[test]
fn long_names_in_small_files_take_little_memory() {
    let wild = |length: usize| -> String {
        let long = "x".repeat(length);
        (0..63)
            .map(|at| format!("import {long}.a{at}.*;\n"))
            .collect()
    };
    let qualified = |at| format!("b.C{at}.m(p);");
    let long = "y".repeat(200_000);
    let classes: String = (0..8_000).map(|at| format!("class E{at} {{}}")).collect();
    let one = |source: String| vec![("A.java".to_string(), source)];
    let eight = (0..8)
        .map(|at| {
            let name = format!("A{at}");
            let source = wild(4_000) + HTTP + &calls(&name, 2_400, qualified);
            (format!("{name}.java"), source)
        })
        .collect();
    for (case, files, notes) in [
        (
            "wildcard imports",
            one(wild(4_000) + HTTP + &calls("A", 2_400, qualified)),
            1,
        ),
        (
            "longer wildcard imports",
            one(wild(12_000) + HTTP + &calls("A", 4_800, qualified)),
            1,
        ),
        ("eight files", eight, 8),
        ("classes", one(format!("package {long};\n{classes}")), 0),
        (
            "same package",
            one(format!("package {long};\n{HTTP}")
                + &calls("A", 3_600, |at| format!("C{at}.m(p);"))),
            1,
        ),
        (
            "import",
            one(format!("import {long}.D;\n{HTTP}")
                + &calls("A", 3_600, |at| format!("D.m{at}(p);"))),
            1,
        ),
    ] {
        assert_eq!(limited(case, &files).len(), notes, "{case}");
    }
}

/// What is kept of all files together has a limit too, and files left out get a note.
#[test]
fn many_files_with_long_names_take_little_memory() {
    let long = "z".repeat(1_000_000);
    let call = |at: usize, long: &str| {
        format!("package a;\n{HTTP}{long}\nclass A{at} {{ void m(HttpServletRequest r) {{ D.m(r); }} }}\n")
    };
    let helper = "package a;\nimport javax.servlet.http.*;\nclass D { static void m(HttpServletRequest r) {} }\n";
    let files = |long: &dyn Fn(usize) -> String| -> Vec<_> {
        (0..70)
            .map(|at| (format!("A{at}.java"), call(at, &long(at))))
            .chain([("D.java".to_string(), helper.to_string())])
            .collect()
    };
    let wild = limited("imports", &files(&|_| format!("import {long}.*;")));
    assert!((1..10).contains(&wild.len()), "{wild:?}");
    // With some types unknown, no call is certain.
    let types = limited("types", &files(&|at| format!("class {long}{at} {{}}")));
    assert_eq!(types.len(), 70);
}
