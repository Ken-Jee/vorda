//! `vorda secrets --history` also checks file and folder names, commit messages, branch and tag
//! names and annotated tag messages, and never prints a token.
//!
//! Every token is built at run time from a fixed seed (see `secrets_support`), so this file holds
//! nothing a secret scanner or push protection could flag.

mod secrets_support;
use secrets_support::*;
use serde_json::{json, Value};
use std::{fs, path::Path};

fn head(root: &Path) -> String {
    git(root, &["rev-parse", "HEAD"]).trim().to_string()
}

/// (found_in, path, line, column, redacted, commit) of every finding.
fn places(result: &Value) -> Vec<(String, String, u64, u64, String, Value)> {
    result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["found_in"].as_str().unwrap_or("content").to_string(),
                f["path"].as_str().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
                f["column"].as_u64().unwrap(),
                f["redacted"].as_str().unwrap().to_string(),
                f["commit"].clone(),
            )
        })
        .collect()
}

#[test]
fn names_messages_refs_and_tag_messages_are_checked() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x5EC2_E75A_4A3E_0001);
    let [file, folder, message, branch, tag_message, content] =
        ["ghp_", "gho_", "ghs_", "ghu_", "ghr_", "ghp_"].map(|prefix| rng.token(prefix));
    let tokens = vec![
        file.clone(),
        folder.clone(),
        message.clone(),
        branch.clone(),
        tag_message.clone(),
        content.clone(),
    ];
    repo(root);
    // A token in a file name, one in a folder name (reported once, at the folder), and the file
    // named after a token also holds that token: the name and the content are two findings.
    write(root, &format!("cfg/{file}.txt"), &file);
    write(root, &format!("{folder}/a.txt"), "clean\n");
    write(root, &format!("{folder}/b.txt"), "clean\n");
    write(root, "plain.txt", &content);
    git(root, &["add", "."]);
    git(
        root,
        &["commit", "-qm", &format!("add config\n\nkey: {message}")],
    );
    let first = head(root);
    // A later commit that keeps the same names reports them once, at the first commit.
    write(root, "later.txt", "clean\n");
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "later"]);
    git(root, &["branch", &format!("feature/{branch}")]);
    git(
        root,
        &[
            "tag",
            "-a",
            "v1",
            "-m",
            &format!("release\nwith {tag_message}"),
        ],
    );

    let run = secrets_in(root, &["--history", "--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    let c = |s: &str| s.to_string();
    assert_eq!(
        places(&result),
        vec![
            (
                c("content"),
                format!("cfg/{}.txt", redacted(&file)),
                1,
                1,
                redacted(&file),
                json!(first)
            ),
            (
                c("content"),
                c("plain.txt"),
                1,
                1,
                redacted(&content),
                json!(first)
            ),
            (
                c("name"),
                format!("cfg/{}.txt", redacted(&file)),
                1,
                5,
                redacted(&file),
                json!(first)
            ),
            (
                c("name"),
                redacted(&folder),
                1,
                1,
                redacted(&folder),
                json!(first)
            ),
            (
                c("commit-message"),
                first.clone(),
                3,
                6,
                redacted(&message),
                json!(first)
            ),
            (
                c("ref-name"),
                format!("refs/heads/feature/{}", redacted(&branch)),
                1,
                20,
                redacted(&branch),
                Value::Null
            ),
            (
                c("tag-message"),
                c("refs/tags/v1"),
                2,
                6,
                redacted(&tag_message),
                Value::Null
            ),
        ]
    );
    assert_eq!(result["findings"][4]["fingerprint"], fingerprint(&message));

    // Text output names each place and never prints a token.
    let run = secrets_in(root, &["--history"], &tokens);
    assert_eq!(run.code, 3);
    assert_eq!(run.stdout.lines().count(), 8, "{}", run.stdout);
    for line in [
        format!(
            "{}:cfg/{}.txt (file or folder name):1:5: ",
            &first[..12],
            redacted(&file)
        ),
        format!("{}:(commit message):3:6: ", &first[..12]),
        format!("refs/heads/feature/{} (ref name):1:20: ", redacted(&branch)),
        "refs/tags/v1 (tag message):2:6: ".to_string(),
    ] {
        assert!(run.stdout.contains(&line), "{line}\n{}", run.stdout);
    }
}

#[test]
fn a_baseline_accepts_a_token_in_a_commit_message() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x5EC2_E75A_4A3E_0002);
    let token = rng.token("ghp_");
    let tokens = vec![token.clone()];
    repo(root);
    write(root, "a.txt", "clean\n");
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", &format!("oops {token}")]);
    let baseline = root.join("baseline.json");
    let file = baseline.to_str().unwrap();

    let run = secrets_in(root, &["--history", "--write-baseline", file], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let mut written: Value = serde_json::from_slice(&fs::read(&baseline).unwrap()).unwrap();
    assert_eq!(written["accepted"][0]["path"], head(root));
    written["accepted"][0]["reason"] = json!("rotated");
    fs::write(&baseline, serde_json::to_vec(&written).unwrap()).unwrap();

    let run = secrets_in(root, &["--history", "--baseline", file, "--json"], &tokens);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(json(&run)["findings"][0]["accepted"], true);
}

#[test]
fn names_that_exclude_leaves_out_are_not_checked() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x5EC2_E75A_4A3E_0003);
    let [in_vendor, vendor_folder, kept_file, kept_folder] =
        ["ghp_", "gho_", "ghs_", "ghu_"].map(|prefix| rng.token(prefix));
    let tokens = vec![
        in_vendor.clone(),
        vendor_folder.clone(),
        kept_file.clone(),
        kept_folder.clone(),
    ];
    repo(root);
    // Under an excluded folder: a file name and a folder name holding tokens.
    write(root, &format!("vendor/{in_vendor}.txt"), "clean\n");
    write(root, &format!("vendor/{vendor_folder}/a.txt"), "clean\n");
    // A file excluded by name inside a kept folder whose own name holds a token: the folder name
    // is still checked, the file name is not.
    write(
        root,
        &format!("{kept_folder}/{kept_file}.min.js"),
        "clean\n",
    );
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "add"]);

    let run = secrets_in(
        root,
        &[
            "--history",
            "--exclude",
            "vendor/",
            "--exclude",
            "*.min.js",
            "--json",
        ],
        &tokens,
    );
    assert_eq!(run.code, 3, "{}", run.stderr);
    let found: Vec<_> = places(&json(&run))
        .into_iter()
        .map(|(found_in, path, _, _, shown, _)| (found_in, path, shown))
        .collect();
    assert_eq!(
        found,
        vec![(
            "name".to_string(),
            redacted(&kept_folder),
            redacted(&kept_folder)
        )]
    );

    // Without --exclude all four names are found.
    let run = secrets_in(root, &["--history", "--json"], &tokens);
    assert_eq!(places(&json(&run)).len(), 4);
}

#[test]
fn a_path_left_out_as_a_folder_is_still_checked_as_a_file() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x5EC2_E75A_4A3E_0004);
    let token = rng.token("ghp_");
    let tokens = vec![token.clone()];
    repo(root);
    // First a folder named after the token, which a folders-only pattern leaves out ...
    write(root, &format!("vendor/{token}/a.txt"), "clean\n");
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "folder"]);
    // ... then a file at the same path, which the pattern does not leave out.
    git(root, &["rm", "-rq", "vendor"]);
    write(root, &format!("vendor/{token}"), "clean\n");
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "file"]);
    let second = head(root);

    let run = secrets_in(
        root,
        &["--history", "--exclude", "vendor/*/", "--json"],
        &tokens,
    );
    assert_eq!(run.code, 3, "{}", run.stderr);
    let found: Vec<_> = places(&json(&run))
        .into_iter()
        .map(|(found_in, path, _, _, _, commit)| (found_in, path, commit))
        .collect();
    assert_eq!(
        found,
        vec![(
            "name".to_string(),
            format!("vendor/{}", redacted(&token)),
            json!(second)
        )]
    );
}

#[test]
fn sarif_results_say_where_a_name_or_message_finding_was_found() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x5EC2_E75A_4A3E_0005);
    let in_file = rng.token("ghp_");
    let in_message = rng.token("ghp_");
    let tokens = vec![in_file.clone(), in_message.clone()];
    repo(root);
    write(root, "a.env", format!("T={in_file}\n"));
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", &format!("oops {in_message}")]);

    let run = secrets_in(root, &["--history", "--sarif"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let log = json(&run);
    let results = log["runs"][0]["results"].as_array().unwrap();
    let mut seen: Vec<(Value, String)> = results
        .iter()
        .map(|r| {
            let uri = &r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"];
            (
                r["properties"]["found_in"].clone(),
                uri.as_str().unwrap().to_string(),
            )
        })
        .collect();
    seen.sort_by_key(|(found_in, _)| found_in.to_string());
    assert_eq!(
        seen,
        vec![
            (json!("commit-message"), head(root)),
            (Value::Null, "a.env".to_string()),
        ]
    );
    for r in results {
        assert_eq!(r["properties"]["commit"], json!(head(root)));
    }
}
