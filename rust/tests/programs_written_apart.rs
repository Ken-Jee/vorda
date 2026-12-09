//! Every file a test runs as a program is made through `tests/program`, never written or copied by
//! the test process itself, so a test running beside it cannot leave it "Text file busy" (see
//! `tests/program/mod.rs`). This finds a script (a string that starts with `#!`) written by
//! `fs::write`, `File::create` or a local `write(` helper, and a system program (`"/bin/…"`,
//! `"/usr/bin/…"`) copied by `fs::copy`, in any test file.
use std::{fs, path::Path};

const WRITERS: [&str; 4] = ["fs::write(", "fs::copy(", "File::create(", "write("];
const SCRIPT: &str = "\"#!/";
const SYSTEM_PROGRAMS: [&str; 2] = ["\"/bin/", "\"/usr/bin/"];

fn offenders(source: &str) -> Vec<String> {
    let mut found = Vec::new();
    for writer in WRITERS {
        for (at, _) in source.match_indices(writer) {
            let before = &source[..at];
            // `write(` also matches the longer writers, `program::write(` and method calls.
            if writer == "write("
                && (before.ends_with("fs::")
                    || before.ends_with('.')
                    || before.ends_with('_')
                    || before.ends_with(|c: char| c.is_alphanumeric()))
            {
                continue;
            }
            if before.ends_with("program::") {
                continue;
            }
            let statement = &source[at..];
            let statement = &statement[..statement.find(';').unwrap_or(statement.len())];
            let program = statement.contains(SCRIPT)
                || (writer == "fs::copy(" && SYSTEM_PROGRAMS.iter().any(|p| statement.contains(p)));
            if program {
                let line = before.matches('\n').count() + 1;
                found.push(format!(
                    "line {line}: {}",
                    statement.lines().next().unwrap()
                ));
            }
        }
    }
    found
}

#[test]
fn no_test_writes_a_program_it_runs_in_its_own_process() {
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut bad = Vec::new();
    let mut files = vec![tests.clone()];
    while let Some(path) = files.pop() {
        if path.is_dir() {
            if path.ends_with("program") || path.ends_with("fixtures") {
                continue;
            }
            files.extend(fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
        } else if path.extension().is_some_and(|e| e == "rs") && !path.ends_with(file!()) {
            let source = fs::read_to_string(&path).unwrap();
            for offender in offenders(&source) {
                bad.push(format!("{}: {offender}", path.display()));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "use program::write or program::copy for these:\n{}",
        bad.join("\n")
    );
}

#[test]
fn the_scan_finds_each_writer_and_skips_the_helper() {
    for source in [
        "fs::write(&p, \"#!/bin/sh\\nexit 0\\n\").unwrap();",
        "fs::write(\n    tools.join(\"x\"),\n    format!(\"#!/bin/sh\\n{body}\"),\n)\n.unwrap();",
        "fs::copy(\"/bin/bash\", &node).unwrap();",
        "fs::copy(\"/usr/bin/env\", &node).unwrap();",
        "File::create(&p).unwrap().write_all(b\"#!/bin/sh\\n\");",
        "write(&hooks, \"pre-commit\", \"#!/bin/sh\\n\");",
    ] {
        assert_eq!(offenders(source).len(), 1, "{source}");
    }
    for source in [
        "program::write(&p, \"#!/bin/sh\\n\");",
        "program::copy(\"/bin/bash\".as_ref(), &node);",
        "fs::write(&p, \"plain data\").unwrap();",
        "write(root, \"pod.yaml\", \"command: [\\\"/usr/bin/kube-apiserver\\\"]\");",
        "fs::write(&p, \"echo '#!/bin/sh' later\").unwrap();",
        "out.write(b\"#!/bin/sh\");",
        "fs::copy(fixture(\"release.pub\"), &key).unwrap();",
    ] {
        assert!(offenders(source).is_empty(), "{source}");
    }
}
