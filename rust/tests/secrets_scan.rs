//! `vorda secrets`: checksum-verified GitHub tokens in a working tree, never printed.
//!
//! No token is written in this file. Every token is built at run time from a fixed seed, so the
//! repository holds nothing a secret scanner or push protection could flag. Assertion messages
//! never print a token or a raw output before the output has been checked for leaks.

mod secrets_support;
use secrets_support::*;
use serde_json::Value;
use std::{fs, path::Path};

#[test]
fn the_test_generator_matches_the_published_checksum_vectors() {
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(base62(0xFFFF_FFFF), "4gfFC3");
}

#[test]
fn only_checksum_valid_tokens_are_found_and_none_is_printed() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x5EC2_E75A_11CE_0001);
    let [pat, oauth, user, server, refresh, second, crlf, fixture, url, last] = [
        "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "ghp_", "ghs_", "ghp_", "gho_", "ghr_",
    ]
    .map(|prefix| rng.token(prefix));
    write(root, ".env", format!("GITHUB_TOKEN={pat}\n"));
    write(
        root,
        "config/app.yaml",
        format!("name: app\nauth:\n  token: \"{oauth}\"\n"),
    );
    write(
        root,
        "app.json",
        format!("{{\"a\": \"{user}\", \"b\": \"{server}\"}}"),
    );
    write(
        root,
        "deploy.sh",
        format!("export T={refresh} U={second}\n"),
    );
    write(root, "windows.txt", format!("one\r\n{crlf}\r\n"));
    write(root, "tests/fixtures/token.txt", &fixture);
    write(
        root,
        "remote.txt",
        format!("url = https://x:{url}@github.com/o/r.git\n"),
    );
    write(root, "end.txt", format!("first line\nlast {last}"));

    // Glued to other text: still found, since the checksum alone decides.
    let [after_letter, percent, escaped, trailing, git_config, objects] =
        ["ghp_", "gho_", "ghp_", "ghr_", "ghp_", "ghp_"].map(|prefix| rng.token(prefix));
    write(
        root,
        "glued.txt",
        format!(
            "x{after_letter}\nuser%3A{percent}@github.com\n\"KEY=\\n{escaped}\"\n{trailing}A more\n"
        ),
    );
    write(root, ".git/config", format!("url = {git_config}\n"));
    write(root, ".git/objects/ab/cdef", &objects);

    // Near-misses, docs examples and placeholders: none is a valid token.
    let near = rng.token("ghp_");
    let short = rng.token("ghp_")[..39].to_string();
    let unknown_prefix = rng.token("ghp_").replacen("ghp_", "ghx_", 1);
    let upper_prefix = rng.token("ghp_").replacen("ghp_", "GHP_", 1);
    write(
        root,
        "near-misses.txt",
        [
            broken(&near),
            short.clone(),
            unknown_prefix.clone(),
            upper_prefix.clone(),
            format!("ghp_{}", "x".repeat(36)),
            "ghp_0123456789abcdefghijklmnopqrstuvwxyz".to_string(),
            "ghp_<your-token-here>".to_string(),
            "token: ${{ secrets.GITHUB_TOKEN }}".to_string(),
            format!("ghp_{}-{}", rng.entropy(20), rng.entropy(15)),
            // The long installation-token format has no checksum; it is not detected yet.
            format!(
                "ghs_1234567_eyJhbGciOiJSUzI1NiJ9.{}.{}",
                rng.entropy(300),
                rng.entropy(86)
            ),
        ]
        .join("\n"),
    );

    let tokens = vec![
        pat.clone(),
        oauth.clone(),
        user.clone(),
        server.clone(),
        refresh.clone(),
        second.clone(),
        crlf.clone(),
        fixture.clone(),
        url.clone(),
        last.clone(),
        after_letter.clone(),
        percent.clone(),
        escaped.clone(),
        trailing.clone(),
        git_config.clone(),
        objects,
        near,
        format!("ghp_{}", &short[4..]),
        format!("ghp_{}", &unknown_prefix[4..]),
        format!("ghp_{}", &upper_prefix[4..]),
    ];

    let run = secrets(&[root.to_str().unwrap(), "--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(result["status"], "secrets-found");
    assert_eq!(
        found(&result, root),
        vec![
            row(".env", 1, 14, &pat),
            row(".git/config", 1, 7, &git_config),
            row("app.json", 1, 8, &user),
            row("app.json", 1, 57, &server),
            row("config/app.yaml", 3, 11, &oauth),
            row("deploy.sh", 1, 10, &refresh),
            row("deploy.sh", 1, 53, &second),
            row("end.txt", 2, 6, &last),
            row("glued.txt", 1, 2, &after_letter),
            row("glued.txt", 2, 8, &percent),
            row("glued.txt", 3, 8, &escaped),
            row("glued.txt", 4, 1, &trailing),
            row("remote.txt", 1, 17, &url),
            row("tests/fixtures/token.txt", 1, 1, &fixture),
            row("windows.txt", 2, 1, &crlf),
        ]
    );
    let first = &result["findings"][0];
    assert_eq!(first["rule"], "github-pat");
    assert_eq!(first["kind"], "GitHub personal access token");
    assert_eq!(first["fingerprint"], fingerprint(&pat).as_str());
    assert_eq!(result["findings"][2]["rule"], "github-app-token");
    assert_eq!(result["findings"][4]["rule"], "github-oauth");
    assert_eq!(result["findings"][5]["rule"], "github-refresh-token");
    // .git/objects is skipped: compressed, and history is its own scan.
    assert_eq!(result["files_scanned"], 11);
    assert_eq!(result["errors"], serde_json::json!([]));

    // The default text output names each place and the redacted form.
    let run = secrets(&[root.to_str().unwrap()], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let env = root.join(".env");
    assert!(
        run.stdout.contains(&format!("{}:1:14", env.display())),
        "{}",
        run.stdout
    );
    assert!(run.stdout.contains(&redacted(&pat)), "{}", run.stdout);
    assert!(serde_json::from_str::<Value>(&run.stdout).is_err());

    // With no PATH it scans the current folder; the same PATH twice is scanned once.
    let run = secrets_in(root, &["--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    assert_eq!(json(&run)["findings"].as_array().unwrap().len(), 15);
    let twice = secrets(
        &[root.to_str().unwrap(), root.to_str().unwrap(), "--json"],
        &tokens,
    );
    assert_eq!(json(&twice)["files_scanned"], 11);
}

#[test]
fn huge_and_binary_files_are_read_in_full_and_random_bytes_never_match() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x5EC2_E75A_11CE_0002);
    let [early, across, end, embedded] = ["ghp_", "gho_", "ghs_", "ghp_"].map(|p| rng.token(p));

    // 3 MiB of text lines; one token straddles the first 1 MiB read boundary.
    let mut huge = Vec::new();
    huge.extend_from_slice(format!("start {early}\n").as_bytes());
    while huge.len() < (1 << 20) - 20 {
        huge.extend_from_slice(b"padding line of text\n");
    }
    huge.truncate((1 << 20) - 20);
    let across_line = huge.iter().filter(|&&b| b == b'\n').count() as u64 + 1;
    let across_column = (huge.len() - huge.iter().rposition(|&b| b == b'\n').unwrap()) as u64;
    huge.extend_from_slice(across.as_bytes());
    huge.push(b'\n');
    while huge.len() < 3 << 20 {
        huge.extend_from_slice(b"padding line of text\n");
    }
    let end_line = huge.iter().filter(|&&b| b == b'\n').count() as u64 + 1;
    huge.extend_from_slice(end.as_bytes());
    write(root, "huge.log", &huge);

    let mut binary = vec![0u8, 1, 2, 255, 0];
    binary.extend_from_slice(embedded.as_bytes());
    binary.extend_from_slice(&[0, 0, 7]);
    write(root, "app.bin", &binary);

    let noise: Vec<u8> = (0..(2 << 20)).map(|_| rng.next() as u8).collect();
    write(root, "noise.bin", &noise);

    let tokens = vec![early.clone(), across.clone(), end.clone(), embedded.clone()];
    let run = secrets(&[root.to_str().unwrap(), "--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    assert_eq!(
        found(&json(&run), root),
        vec![
            row("app.bin", 1, 6, &embedded),
            row("huge.log", 1, 7, &early),
            row("huge.log", across_line, across_column, &across),
            row("huge.log", end_line, 1, &end),
        ]
    );
}

#[test]
fn a_clean_tree_exits_zero_and_bad_arguments_are_usage_errors() {
    let temp = tempfile::tempdir().unwrap();
    write(temp.path(), "readme.md", "nothing here\n");
    let run = secrets(&[temp.path().to_str().unwrap(), "--json"], &[]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(result["status"], "no-secrets-found");
    assert_eq!(result["findings"], serde_json::json!([]));
    assert_eq!(result["files_scanned"], 1);

    let run = secrets(&["--typo"], &[]);
    assert_eq!(run.code, 64);
    assert_eq!(
        serde_json::from_str::<Value>(&run.stderr).unwrap()["status"],
        "usage_error"
    );
    assert!(run.stdout.is_empty());

    let missing = temp.path().join("missing");
    let run = secrets(&[missing.to_str().unwrap()], &[]);
    assert_eq!(run.code, 2, "{}", run.stderr);
    assert!(run.stdout.is_empty());

    let run = secrets(&["--help"], &[]);
    assert_eq!(run.code, 0);
    assert!(run.stdout.starts_with("Usage: vorda secrets"));
}

#[test]
fn a_folder_named_twice_or_inside_another_is_scanned_once() {
    let temp = tempfile::tempdir().unwrap();
    let token = Rng(0x5EC2_E75A_11CE_0006).token("ghp_");
    write(temp.path(), "a/b/t.env", &token);
    let run = secrets_in(
        temp.path(),
        &["a/b", "./a", "a", "--json"],
        std::slice::from_ref(&token),
    );
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(result["files_scanned"], 1);
    assert_eq!(
        found(&result, Path::new("")),
        vec![row("./a/b/t.env", 1, 1, &token)]
    );
}

#[test]
fn vendored_folders_are_skipped_with_a_reason_and_checked_when_named() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    let mut rng = Rng(0x5EC2_E75A_11CE_0009);
    let tokens: Vec<String> = (0..7).map(|_| rng.token("ghp_")).collect();
    // Typical vendored trees: a vendored crate's test CA, and a virtualenv's installed packages.
    let vendored = [
        "bridge/vendor/dep/third_party/tls/test-ca/ecdsa/end.key",
        ".venv/lib/python3.14/site-packages/pyjwt-2.9.0.dist-info/METADATA",
        "web/node_modules/pkg/test/key.txt",
        "infra/.terraform/modules/net/main.tf",
        "usr/lib/python3/dist-packages/pkg/fixture.txt",
    ];
    for (path, token) in vendored.iter().zip(&tokens) {
        write(&root, path, token);
    }
    // The user's own file, and a file (not a folder) named like one, are still read.
    write(&root, "app/settings.env", &tokens[5]);
    write(&root, "docs/vendor", &tokens[6]);

    let run = secrets(&[root.to_str().unwrap(), "--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(
        found(&result, &root),
        vec![
            row("app/settings.env", 1, 1, &tokens[5]),
            row("docs/vendor", 1, 1, &tokens[6]),
        ]
    );
    let mut skipped: Vec<(String, String)> = result["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            let root = root.to_str().unwrap().replace('\\', "/");
            let path = s["path"].as_str().unwrap().replace('\\', "/");
            let path = path.strip_prefix(root.as_str()).unwrap_or(&path);
            (path.to_string(), s["reason"].as_str().unwrap().to_string())
        })
        .collect();
    skipped.sort();
    let reason = "vendored folder (pass it as a PATH to check it)".to_string();
    assert_eq!(
        skipped,
        [
            "/.venv/lib/python3.14/site-packages",
            "/bridge/vendor",
            "/infra/.terraform",
            "/usr/lib/python3/dist-packages",
            "/web/node_modules",
        ]
        .map(|p| (p.to_string(), reason.clone())),
    );
    // Skipping is not unknown: the status depends on findings and read errors only.
    std::fs::remove_file(root.join("app/settings.env")).unwrap();
    std::fs::remove_file(root.join("docs/vendor")).unwrap();
    let run = secrets(&[root.to_str().unwrap()], &tokens);
    assert_eq!(run.code, 0, "{}", run.stderr);
    let stderr = run.stderr.replace('\\', "/");
    assert!(
        stderr.contains("Skipped ")
            && stderr.contains("/bridge/vendor: vendored folder (pass it as a PATH to check it)"),
        "{}",
        run.stderr
    );
    assert!(!run.stderr.contains("symbolic link"), "{}", run.stderr);

    // Named next to the folder that holds it, a vendored folder, a subfolder, or a regular file
    // inside it is still read, and each file once; a named vendored folder itself is not also
    // reported as skipped.
    for named in [
        "bridge/vendor",
        "bridge/vendor/dep",
        "bridge/vendor/dep/third_party/tls/test-ca/ecdsa/end.key",
        ".venv/lib/python3.14/site-packages",
    ] {
        let run = secrets(
            &[
                root.to_str().unwrap(),
                root.join(named).to_str().unwrap(),
                "--json",
            ],
            &tokens,
        );
        assert_eq!(run.code, 3, "{named}: {}", run.stderr);
        let result = json(&run);
        assert_eq!(result["findings"].as_array().unwrap().len(), 1, "{named}");
        if named == "bridge/vendor" {
            let skipped_paths: Vec<String> = result["skipped"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s["path"].as_str().unwrap().replace('\\', "/"))
                .collect();
            assert!(
                !skipped_paths.iter().any(|p| p.ends_with("/bridge/vendor")),
                "named vendored PATH should not also be listed as skipped: {skipped_paths:?}"
            );
        }
    }
    // A regular file named `vendor` passed next to its parent folder stays part of the parent walk:
    // scanned once and in the parent's lexical order, not promoted to its own root.
    write(&root, "docs/vendor", &tokens[6]);
    write(&root, "z/last.env", &tokens[5]);
    let run = secrets(
        &[
            root.to_str().unwrap(),
            root.join("docs/vendor").to_str().unwrap(),
            "--json",
        ],
        &tokens,
    );
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(result["files_scanned"], 2, "{result}");
    let paths: Vec<String> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let root = root.to_str().unwrap().replace('\\', "/");
            let path = f["path"].as_str().unwrap().replace('\\', "/");
            path.strip_prefix(&format!("{root}/"))
                .unwrap_or(&path)
                .to_string()
        })
        .collect();
    assert_eq!(paths, vec!["docs/vendor", "z/last.env"], "{result}");
    std::fs::remove_file(root.join("docs/vendor")).unwrap();
    std::fs::remove_file(root.join("z/last.env")).unwrap();
    // In either order: the parent first or the vendored folder first.
    let run = secrets(
        &[
            root.join("bridge/vendor").to_str().unwrap(),
            root.to_str().unwrap(),
            "--json",
        ],
        &tokens,
    );
    assert_eq!(run.code, 3, "{}", run.stderr);
    assert_eq!(json(&run)["findings"].as_array().unwrap().len(), 1);
    let run = secrets(
        &[
            root.join("bridge/vendor").to_str().unwrap(),
            root.join("bridge/vendor/dep").to_str().unwrap(),
            "--json",
        ],
        &tokens,
    );
    assert_eq!(json(&run)["findings"].as_array().unwrap().len(), 1);

    // Named as a PATH, a vendored folder (or one inside it) is read.
    let named = root.join("bridge/vendor");
    let run = secrets(&[named.to_str().unwrap(), "--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    assert_eq!(json(&run)["findings"].as_array().unwrap().len(), 1);
    let named = root.join(".venv/lib/python3.14/site-packages/pyjwt-2.9.0.dist-info");
    let run = secrets(&[named.to_str().unwrap(), "--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);

    // Repeating a regular file PATH under a vendored or `.git/objects` ancestor (even an ancestor
    // outside the scanned project, and with or without `--exclude`) scans that file only once.
    let vendored_file = root.join("bridge/vendor/dep/third_party/tls/test-ca/ecdsa/end.key");
    for extra in [&[][..], &["--exclude", "nonexistent"][..]] {
        let mut args = vec![
            vendored_file.to_str().unwrap(),
            vendored_file.to_str().unwrap(),
            "--json",
        ];
        args.extend_from_slice(extra);
        let run = secrets(&args, &tokens);
        assert_eq!(run.code, 3, "{extra:?}: {}", run.stderr);
        let result = json(&run);
        assert_eq!(result["files_scanned"], 1, "{extra:?}: {result}");
        assert_eq!(
            result["findings"].as_array().unwrap().len(),
            1,
            "{extra:?}: {result}"
        );
    }
    let git_obj = root.join(".git/objects/ab/cd");
    write(&root, ".git/objects/ab/cd", &tokens[5]);
    let run = secrets(
        &[
            git_obj.to_str().unwrap(),
            git_obj.to_str().unwrap(),
            "--json",
        ],
        &tokens,
    );
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(result["files_scanned"], 1, "{result}");
    assert_eq!(result["findings"].as_array().unwrap().len(), 1, "{result}");

    let enclosing = temp.path().join("vendor/myproj");
    write(&enclosing, "app.env", &tokens[6]);
    let app_env = enclosing.join("app.env");
    let app_env_dot = enclosing.join("./app.env");
    let run = secrets(
        &[
            app_env.to_str().unwrap(),
            app_env_dot.to_str().unwrap(),
            "--json",
        ],
        &tokens,
    );
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(result["files_scanned"], 1, "{result}");
    assert_eq!(result["findings"].as_array().unwrap().len(), 1, "{result}");
}

#[test]
fn a_token_in_an_argument_or_a_file_name_is_never_printed() {
    let temp = tempfile::tempdir().unwrap();
    let mut rng = Rng(0x5EC2_E75A_11CE_0003);
    let name = rng.token("ghp_");
    let inside = rng.token("gho_");
    write(temp.path(), &format!("{name}.txt"), &inside);
    let tokens = vec![name.clone(), inside.clone()];

    let run = secrets(&[temp.path().to_str().unwrap(), "--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    let path = result["findings"][0]["path"].as_str().unwrap();
    assert!(
        path.ends_with(&format!("{}.txt", redacted(&name))),
        "{path}"
    );

    let run = secrets(&[&format!("--token={name}")], &tokens);
    assert_eq!(run.code, 64);
    let run = secrets(&[temp.path().join(&name).to_str().unwrap()], &tokens);
    assert_eq!(run.code, 2);
}

#[cfg(unix)]
#[test]
fn symbolic_links_are_skipped_and_unreadable_files_make_the_result_unknown() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("tree");
    let mut rng = Rng(0x5EC2_E75A_11CE_0004);
    let [inside, outside, locked] = ["ghp_", "gho_", "ghs_"].map(|p| rng.token(p));
    write(&root, "real.txt", &inside);
    write(temp.path(), "outside.txt", &outside);
    symlink(root.join("real.txt"), root.join("link-in.txt")).unwrap();
    symlink(temp.path().join("outside.txt"), root.join("link-out.txt")).unwrap();
    symlink(temp.path(), root.join("link-dir")).unwrap();
    // A FIFO is listed as skipped and never opened, so the walk cannot hang on it.
    let fifo = std::ffi::CString::new(root.join("pipe").to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let tokens = vec![inside.clone(), outside.clone(), locked.clone()];

    let run = secrets(&[root.to_str().unwrap(), "--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(found(&result, &root), vec![row("real.txt", 1, 1, &inside)]);
    let skipped: Vec<&str> = result["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["path"].as_str().unwrap())
        .collect();
    assert_eq!(skipped.len(), 4, "{skipped:?}");
    assert_eq!(result["files_scanned"], 1);
    let run = secrets(&[root.to_str().unwrap()], &tokens);
    assert!(run.stderr.contains("Skipped 4 "), "{}", run.stderr);

    // A named symbolic link or FIFO is refused rather than followed or opened.
    for named in ["link-in.txt", "pipe"] {
        let run = secrets(&[root.join(named).to_str().unwrap()], &tokens);
        assert_eq!(run.code, 2, "{named}: {}", run.stderr);
        assert!(run.stdout.is_empty());
    }

    // Root reads every file, so the unreadable cases only hold for other users.
    if unsafe { libc::geteuid() } != 0 {
        // Findings win, as in scan: a found token exits 3 even when another file went unread.
        write(&root, "locked.txt", &locked);
        let path = root.join("locked.txt");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        let run = secrets(&[root.to_str().unwrap(), "--json"], &tokens);
        assert_eq!(run.code, 3, "{}", run.stderr);
        let result = json(&run);
        assert_eq!(result["status"], "secrets-found");
        assert_eq!(found(&result, &root).len(), 1);
        assert_eq!(result["errors"].as_array().unwrap().len(), 1);

        // With nothing found, an unread file makes the result unknown.
        let run = secrets(&[path.to_str().unwrap(), "--json"], &tokens);
        let text = secrets(&[path.to_str().unwrap()], &tokens);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(run.code, 2, "{}", run.stderr);
        assert_eq!(json(&run)["status"], "unknown");
        // An incomplete result never reads as clean.
        assert_eq!(text.code, 2);
        assert!(!text.stdout.contains("No secrets found"), "{}", text.stdout);
        assert!(
            text.stdout.contains("Not a clean result"),
            "{}",
            text.stdout
        );
        assert!(text.stderr.contains("locked.txt"), "{}", text.stderr);
    }
}
