//! `vorda secrets --exclude PATTERN`: matching files and folders are left out of a folder scan, a
//! staged scan and a history scan, and no token is ever printed.
//!
//! Every token is built at run time from a fixed seed (see `secrets_support`), so this file holds
//! nothing a secret scanner or push protection could flag.

mod secrets_support;
use secrets_support::*;
use std::path::Path;

#[test]
fn excluded_files_and_folders_are_not_scanned() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x5EC2_E75A_E8C1_0001);
    let tokens: Vec<String> = (0..9).map(|_| rng.token("ghp_")).collect();
    // Excluded: any folder named pkgs, folders named build, minified files, lib3p/lib.
    write(root, "pkgs/pkg/index.js", &tokens[0]);
    write(root, "app/pkgs/x/a.env", &tokens[1]);
    write(root, "build/out.txt", &tokens[2]);
    write(root, "web/app.min.js", &tokens[3]);
    write(root, "lib3p/lib/key.txt", &tokens[4]);
    // Kept: a file named build (the pattern is for folders), another lib3p folder, lib3p/lib
    // below the root (the pattern with a slash starts at the root), and a name only like a match.
    write(root, "docs/build", &tokens[5]);
    write(root, "lib3p/other/key.txt", &tokens[6]);
    write(root, "src/lib3p/lib/key.txt", &tokens[7]);
    write(root, "app.min.js.map", &tokens[8]);

    let args = [
        "--exclude",
        "pkgs",
        "--exclude",
        "build/",
        "--exclude",
        "*.min.js",
        "--exclude",
        "/lib3p/lib",
    ];
    let mut json_args = args.to_vec();
    json_args.extend([root.to_str().unwrap(), "--json"]);
    let run = secrets(&json_args, &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(
        found(&result, root),
        vec![
            row("app.min.js.map", 1, 1, &tokens[8]),
            row("docs/build", 1, 1, &tokens[5]),
            row("lib3p/other/key.txt", 1, 1, &tokens[6]),
            row("src/lib3p/lib/key.txt", 1, 1, &tokens[7]),
        ]
    );
    assert_eq!(result["files_scanned"], 4);
    // Each excluded file or folder counts once; nothing inside an excluded folder is opened.
    assert_eq!(result["excluded"], 5);

    // Text output says how many were left out.
    let mut text_args = args.to_vec();
    text_args.push(root.to_str().unwrap());
    let run = secrets(&text_args, &tokens);
    assert_eq!(run.code, 3);
    assert!(
        run.stdout
            .ends_with("\n4 secrets found in 4 scanned files (5 left out by --exclude).\n"),
        "{}",
        run.stdout
    );

    // Patterns are relative to each PATH: run from inside, `*` stays within one folder, `**`
    // crosses folders.
    let run = secrets_in(
        root,
        &[
            "--exclude",
            ".//*/key.txt",
            "--exclude",
            "**/lib",
            "--exclude",
            "doc**build",
            "--json",
        ],
        &tokens,
    );
    let result = json(&run);
    let paths: Vec<String> = found(&result, Path::new("."))
        .into_iter()
        .map(|f| f.0)
        .collect();
    assert_eq!(
        paths,
        vec![
            "app/pkgs/x/a.env",
            "app.min.js.map",
            "build/out.txt",
            "docs/build",
            "lib3p/other/key.txt",
            "pkgs/pkg/index.js",
            "web/app.min.js",
        ]
    );
}

#[test]
fn excluded_paths_are_left_out_of_staged_and_history_scans() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x5EC2_E75A_E8C1_0002);
    let [vendored, copied, kept, staged_vendored, staged_kept] =
        ["ghp_", "gho_", "ghs_", "ghu_", "ghr_"].map(|prefix| rng.token(prefix));
    let tokens = vec![
        vendored.clone(),
        copied.clone(),
        kept.clone(),
        staged_vendored.clone(),
        staged_kept.clone(),
    ];
    repo(root);
    write(root, "third_party/lib.txt", &vendored);
    write(root, "third_party/copy.txt", &copied);
    write(root, "app.env", &kept);
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "one"]);
    // The same content later at a path that is not excluded is found there.
    write(root, "src/copy.txt", &copied);
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "two"]);

    let run = secrets_in(
        root,
        &["--history", "--exclude", "third_party", "--json"],
        &tokens,
    );
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(
        found(&result, Path::new("")),
        vec![
            row("app.env", 1, 1, &kept),
            row("src/copy.txt", 1, 1, &copied),
        ]
    );
    // Two file versions were at excluded paths.
    assert_eq!(result["excluded"], 2);

    write(root, "third_party/new.txt", &staged_vendored);
    write(root, "sub/new.txt", &staged_kept);
    git(root, &["add", "."]);
    let run = secrets_in(
        &root.join("sub"),
        &["--staged", "--exclude", "third_party/", "--json"],
        &tokens,
    );
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(
        found(&result, Path::new("")),
        vec![row("sub/new.txt", 1, 1, &staged_kept)]
    );
    assert_eq!(result["excluded"], 1);
}

#[test]
fn a_path_named_inside_another_is_never_left_out_and_matches_from_itself() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x5EC2_E75A_E8C1_0003);
    let tokens: Vec<String> = (0..5).map(|_| rng.token("ghp_")).collect();
    write(root, ".env", &tokens[0]);
    write(root, "other.env", &tokens[1]);
    write(root, "vendor/x.txt", &tokens[2]);
    write(root, "vendor/lib/key.txt", &tokens[3]);
    write(root, "vendor/lib/deep/key.txt", &tokens[4]);
    // `.env` and `vendor/lib` are named, so they are scanned although patterns match them, and
    // `/key.txt` matches from `vendor/lib`, not from the current folder.
    let run = secrets_in(
        root,
        &[
            ".",
            ".env",
            "vendor/lib",
            "--exclude",
            "*.env",
            "--exclude",
            "vendor",
            "--exclude",
            "/key.txt",
            "--json",
        ],
        &tokens,
    );
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(
        found(&result, Path::new(".")),
        vec![
            row(".env", 1, 1, &tokens[0]),
            row("vendor/lib/deep/key.txt", 1, 1, &tokens[4]),
        ]
    );
    assert_eq!(result["files_scanned"], 2);
    assert_eq!(result["excluded"], 3);
}

#[test]
fn a_missing_object_only_at_an_excluded_path_is_not_needed() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    repo(root);
    write(root, "a.txt", "a\n");
    write(root, "third_party/gone.txt", "gone\n");
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "base"]);
    let object = git(root, &["rev-parse", "HEAD:third_party/gone.txt"])
        .trim()
        .to_string();
    std::fs::remove_file(
        root.join(".git/objects")
            .join(&object[..2])
            .join(&object[2..]),
    )
    .unwrap();
    let run = secrets_in(
        root,
        &["--history", "--exclude", "third_party", "--json"],
        &[],
    );
    assert_eq!(run.code, 0, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(result["errors"], serde_json::json!([]));
    assert_eq!(result["files_scanned"], 1);
    assert_eq!(result["excluded"], 1);
}

#[test]
fn an_exclude_needs_a_pattern() {
    for args in [
        &["--exclude"][..],
        &["--exclude", ""],
        &["--exclude", "/"],
        &["--exclude", "./"],
        &["--exclude", "--json"],
    ] {
        let run = secrets(args, &[]);
        assert_eq!(run.code, 64, "{args:?}: {}", run.stderr);
        assert!(
            run.stderr.contains("--exclude needs a PATTERN"),
            "{args:?}: {}",
            run.stderr
        );
    }
}
