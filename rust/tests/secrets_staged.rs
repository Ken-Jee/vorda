//! `vorda secrets --staged`: only what the next commit would add is scanned, read from git's index
//! without running hooks or changing the repository, and no token is ever printed.
//!
//! Every token is built at run time from a fixed seed (see `secrets_support`), so this file holds
//! nothing a secret scanner or push protection could flag.
mod program;

mod secrets_support;
use secrets_support::*;
use serde_json::Value;
use std::{fs, path::Path, process::Command};

#[test]
fn only_the_staged_content_of_changed_files_is_scanned() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x5EC2_E75A_5A6E_0001);
    let [committed, gone, added, changed, edited_away, unstaged, untracked, intent, deep] = [
        "ghp_", "gho_", "ghs_", "ghu_", "ghr_", "ghp_", "gho_", "ghs_", "ghp_",
    ]
    .map(|prefix| rng.token(prefix));
    let tokens = vec![
        committed.clone(),
        gone.clone(),
        added.clone(),
        changed.clone(),
        edited_away.clone(),
        unstaged.clone(),
        untracked.clone(),
        intent.clone(),
        deep.clone(),
    ];
    repo(root);
    write(root, "committed.env", format!("T={committed}\n"));
    write(root, "gone.env", format!("T={gone}\n"));
    write(root, "changed.yaml", "token: none\n");
    write(root, "edited.txt", "clean\n");
    write(root, "unstaged.txt", "clean\n");
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "base"]);

    // Staged: a new file, a changed file, and a file whose staged copy differs from the work tree.
    write(root, "new.json", format!("{{\"t\": \"{added}\"}}"));
    write(
        root,
        "changed.yaml",
        format!("token: none\nnext: {changed}\n"),
    );
    write(root, "edited.txt", format!("clean {edited_away}\n"));
    write(root, "sub/deep.env", format!("T={deep}"));
    git(
        root,
        &["add", "new.json", "changed.yaml", "edited.txt", "sub"],
    );
    write(root, "edited.txt", "clean\n");
    // Not staged: a work-tree edit, an untracked file, an intent-to-add file and a removed file.
    write(root, "unstaged.txt", format!("clean {unstaged}\n"));
    write(root, "untracked.txt", &untracked);
    write(root, "intent.txt", &intent);
    git(root, &["add", "-N", "intent.txt"]);
    git(root, &["rm", "-q", "--cached", "gone.env"]);
    let index = fs::read(root.join(".git/index")).unwrap();

    // Run from a subfolder: the whole index is scanned and paths are relative to the root.
    let run = secrets_in(&root.join("sub"), &["--staged", "--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(result["status"], "secrets-found");
    assert_eq!(
        found(&result, Path::new("")),
        vec![
            row("changed.yaml", 2, 7, &changed),
            row("edited.txt", 1, 7, &edited_away),
            row("new.json", 1, 8, &added),
            row("sub/deep.env", 1, 3, &deep),
        ]
    );
    assert_eq!(result["findings"][2]["rule"], "github-app-token");
    assert_eq!(result["findings"][2]["fingerprint"], fingerprint(&added));
    assert_eq!(result["files_scanned"], 4);
    assert_eq!(result["errors"], serde_json::json!([]));
    assert_eq!(fs::read(root.join(".git/index")).unwrap(), index);

    let run = secrets_in(root, &["--staged"], &tokens);
    assert_eq!(run.code, 3);
    assert!(
        run.stdout.contains(&format!(
            "new.json:1:8: GitHub App installation token {}\n",
            redacted(&added)
        )),
        "{}",
        run.stdout
    );
}

#[test]
fn a_repository_with_no_commits_scans_everything_staged() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let token = Rng(0x5EC2_E75A_5A6E_0002).token("ghp_");
    repo(root);
    write(root, "clean.txt", "nothing here\n");
    git(root, &["add", "clean.txt"]);
    let run = secrets_in(root, &["--staged", "--json"], &[]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(json(&run)["status"], "no-secrets-found");
    assert_eq!(json(&run)["files_scanned"], 1);

    write(root, "first.env", format!("T={token}\n"));
    git(root, &["add", "first.env"]);
    let run = secrets_in(root, &["--staged", "--json"], std::slice::from_ref(&token));
    assert_eq!(run.code, 3, "{}", run.stderr);
    assert_eq!(
        found(&json(&run), Path::new("")),
        vec![row("first.env", 1, 3, &token)]
    );
}

#[test]
fn submodules_and_conflicts_are_skipped_and_a_missing_object_is_unknown() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let token = Rng(0x5EC2_E75A_5A6E_0003).token("gho_");
    repo(root);
    write(root, "a.txt", "base\n");
    git(root, &["add", "a.txt"]);
    git(root, &["commit", "-qm", "base"]);
    git(root, &["checkout", "-qb", "side"]);
    write(root, "a.txt", "side\n");
    git(root, &["commit", "-qam", "side"]);
    git(root, &["checkout", "-q", "main"]);
    write(root, "a.txt", "main\n");
    git(root, &["commit", "-qam", "main"]);
    let merge = Command::new("git")
        .current_dir(root)
        .args(["-c", "user.name=T", "-c", "user.email=t@example.invalid"])
        .args(["merge", "-q", "side"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .output()
        .unwrap();
    assert!(!merge.status.success(), "the merge should conflict");
    let commit = "1111111111111111111111111111111111111111";
    let missing = "2222222222222222222222222222222222222222";
    git(
        root,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{commit},module"),
        ],
    );
    git(
        root,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("100644,{missing},ghost.txt"),
        ],
    );

    let run = secrets_in(root, &["--staged", "--json"], &[]);
    assert_eq!(run.code, 2, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(result["status"], "unknown");
    assert_eq!(
        result["skipped"],
        serde_json::json!([
            {"path": "a.txt", "reason": "unresolved conflict"},
            {"path": "module", "reason": "submodule"},
        ])
    );
    assert_eq!(result["errors"][0]["path"], "ghost.txt");
    let run = secrets_in(root, &["--staged"], &[]);
    assert_eq!(run.code, 2);
    assert!(
        run.stdout.contains("Not a clean result (exit 2)"),
        "{}",
        run.stdout
    );

    // Findings win over the unreadable object.
    write(root, "leak.env", &token);
    git(root, &["add", "leak.env"]);
    let run = secrets_in(root, &["--staged", "--json"], std::slice::from_ref(&token));
    assert_eq!(run.code, 3, "{}", run.stderr);
    assert_eq!(
        found(&json(&run), Path::new("")),
        vec![row("leak.env", 1, 1, &token)]
    );
}

#[cfg(unix)]
#[test]
fn repository_hooks_and_monitors_never_run() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    fs::create_dir(&root).unwrap();
    repo(&root);
    let marker = temp.path().join("ran");
    let script = temp.path().join("hook.sh");
    program::write(
        &script,
        format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
    );
    let script = script.to_str().unwrap();
    git(&root, &["config", "core.fsmonitor", script]);
    git(
        &root,
        &["config", "core.hooksPath", temp.path().to_str().unwrap()],
    );
    for hook in ["pre-commit", "post-index-change", "reference-transaction"] {
        program::copy(script.as_ref(), &temp.path().join(hook));
    }
    write(&root, "a.txt", "clean\n");
    git(&root, &["add", "a.txt"]);
    let _ = fs::remove_file(&marker);

    let run = secrets_in(&root, &["--staged"], &[]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(!marker.exists(), "a repository hook or monitor ran");
}

/// The pre-commit use: `git commit -a` stages into a temporary index (`GIT_INDEX_FILE`), and the
/// hook must read that one, not `.git/index`.
#[cfg(unix)]
#[test]
fn a_pre_commit_hook_blocks_a_commit_that_would_add_a_token() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    let hooks = temp.path().join("hooks");
    fs::create_dir(&root).unwrap();
    let token = Rng(0x5EC2_E75A_5A6E_0004).token("ghp_");
    repo(&root);
    write(&root, "a.txt", "clean\n");
    git(&root, &["add", "a.txt"]);
    git(&root, &["commit", "-qm", "base"]);
    fs::create_dir(&hooks).unwrap();
    program::write(
        &hooks.join("pre-commit"),
        format!(
            "#!/bin/sh\nexec '{}' --state '{}' secrets --staged\n",
            env!("CARGO_BIN_EXE_vorda"),
            temp.path().join("state").display()
        ),
    );
    git(
        &root,
        &["config", "core.hooksPath", hooks.to_str().unwrap()],
    );
    write(&root, "a.txt", format!("clean {token}\n"));

    let commit = Command::new("git")
        .current_dir(&root)
        .args(["-c", "user.name=T", "-c", "user.email=t@example.invalid"])
        .args(["commit", "-qam", "leak"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .output()
        .unwrap();
    assert_no_leak(&commit.stdout, std::slice::from_ref(&token));
    assert_no_leak(&commit.stderr, std::slice::from_ref(&token));
    assert!(!commit.status.success(), "the hook let the commit through");
    // Git sends a hook's output to its own stderr.
    let printed = String::from_utf8_lossy(&commit.stderr);
    assert!(
        printed.contains(&format!(
            "a.txt:1:7: GitHub personal access token {}",
            redacted(&token)
        )),
        "{printed}"
    );
}

#[test]
fn outside_a_repository_stops_the_run_and_a_path_is_a_usage_error() {
    let temp = tempfile::tempdir().unwrap();
    // A broken `.git` file, so the result does not depend on where the temporary folder sits.
    write(temp.path(), ".git", "not a repository\n");
    let run = secrets_in(temp.path(), &["--staged"], &[]);
    assert_eq!(run.code, 2, "{}", run.stderr);
    assert!(run.stdout.is_empty());
    assert!(!run.stderr.is_empty());

    let run = secrets_in(temp.path(), &["--staged", "."], &[]);
    assert_eq!(run.code, 64);
    assert_eq!(
        serde_json::from_str::<Value>(&run.stderr).unwrap()["status"],
        "usage_error"
    );
}
