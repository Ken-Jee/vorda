//! `vorda secrets --history`: every file version reachable from any ref is scanned once, each
//! token is reported at the first commit and path it appears in, the repository is never changed,
//! and no token is ever printed.
//!
//! Every token is built at run time from a fixed seed (see `secrets_support`), so this file holds
//! nothing a secret scanner or push protection could flag.
mod program;

mod secrets_support;
use secrets_support::*;
use serde_json::{json, Value};
use std::{fs, path::Path};

/// (commit, path, line, column, redacted form) of every finding.
fn history(result: &Value) -> Vec<(Value, String, u64, u64, String)> {
    result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["commit"].clone(),
                f["path"].as_str().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
                f["column"].as_u64().unwrap(),
                f["redacted"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn at(
    commit: &str,
    path: &str,
    line: u64,
    column: u64,
    token: &str,
) -> (Value, String, u64, u64, String) {
    (
        json!(commit),
        path.to_string(),
        line,
        column,
        redacted(token),
    )
}

fn head(root: &Path) -> String {
    git(root, &["rev-parse", "HEAD"]).trim().to_string()
}

/// Every file under `.git`, which a read-only scan must leave as it was.
fn git_state(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();
    let mut pending = vec![root.join(".git")];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                files.push((path.display().to_string(), fs::read(&path).unwrap()));
            }
        }
    }
    files.sort();
    files
}

#[test]
fn every_reachable_version_is_scanned_and_each_token_reported_once() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x5EC3_415C_0000_0001);
    let [deleted, kept, side, merged, tagged, reused, unreachable, staged, untracked, message] = [
        "ghp_", "gho_", "ghs_", "ghu_", "ghr_", "ghp_", "gho_", "ghs_", "ghu_", "ghr_",
    ]
    .map(|prefix| rng.token(prefix));
    let tokens = vec![
        deleted.clone(),
        kept.clone(),
        side.clone(),
        merged.clone(),
        tagged.clone(),
        reused.clone(),
        unreachable.clone(),
        staged.clone(),
        untracked.clone(),
        message.clone(),
    ];
    repo(root);

    // Added, then deleted in the next commit: still in history.
    write(root, "config.env", format!("A=1\nT={deleted}\n"));
    write(root, "clean.txt", "nothing\n");
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "add config"]);
    let added = head(root);
    git(root, &["rm", "-q", "config.env"]);
    git(
        root,
        &["commit", "-qm", &format!("remove config {message}")],
    );
    let removed = head(root);

    // Kept through later edits of the same file: one finding, at the commit that added it.
    write(root, "notes.md", format!("# Notes\ntoken: {kept}\n"));
    git(root, &["add", "notes.md"]);
    git(root, &["commit", "-qm", "notes"]);
    let noted = head(root);
    write(root, "notes.md", format!("# Notes\nmore\ntoken: {kept}\n"));
    git(root, &["commit", "-qam", "edit notes"]);
    // The same token in another file is its own finding.
    write(root, "copy/notes.md", format!("token: {kept}\n"));
    git(root, &["add", "copy"]);
    git(root, &["commit", "-qm", "copy"]);
    let copied = head(root);

    // On another branch, and in a merge's own change (not in either parent).
    git(root, &["checkout", "-qb", "side"]);
    write(root, "side.yaml", format!("key: {side}\n"));
    git(root, &["add", "side.yaml"]);
    git(root, &["commit", "-qm", "side"]);
    let sided = head(root);
    git(root, &["checkout", "-q", "main"]);
    write(root, "main.txt", "main\n");
    git(root, &["add", "main.txt"]);
    git(root, &["commit", "-qm", "main"]);
    git(root, &["merge", "-q", "--no-ff", "--no-commit", "side"]);
    write(root, "merge.txt", format!("{merged}\n"));
    git(root, &["add", "merge.txt"]);
    git(root, &["commit", "-qm", "merge"]);
    let merge = head(root);

    // A tag pointing straight at a file object, in no commit.
    let object = {
        write(root, "loose.txt", format!("x {tagged}"));
        let object = git(root, &["hash-object", "-w", "loose.txt"])
            .trim()
            .to_string();
        fs::remove_file(root.join("loose.txt")).unwrap();
        object
    };
    git(root, &["tag", "blob-tag", &object]);

    // The same file content committed again at another path: read once, reported at both.
    write(root, "again/config.env", format!("A=1\nT={deleted}\n"));
    write(root, "reuse.txt", format!("{reused}\n"));
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "again"]);
    let again = head(root);

    // Not in history: a commit on a deleted branch, a staged file and an untracked file.
    git(root, &["checkout", "-qb", "gone"]);
    write(root, "gone.txt", &unreachable);
    git(root, &["add", "gone.txt"]);
    git(root, &["commit", "-qm", "gone"]);
    git(root, &["checkout", "-q", "main"]);
    git(root, &["branch", "-qD", "gone"]);
    write(root, "staged.txt", &staged);
    git(root, &["add", "staged.txt"]);
    write(root, "untracked.txt", &untracked);
    let before = git_state(root);

    // From a subfolder, the whole repository is scanned.
    fs::create_dir(root.join("sub")).unwrap();
    let run = secrets_in(&root.join("sub"), &["--history", "--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(result["status"], "secrets-found");
    assert_eq!(
        history(&result),
        vec![
            at(&added, "config.env", 2, 3, &deleted),
            at(&noted, "notes.md", 2, 8, &kept),
            at(&copied, "copy/notes.md", 1, 8, &kept),
            at(&sided, "side.yaml", 1, 6, &side),
            at(&merge, "merge.txt", 1, 1, &merged),
            at(&again, "again/config.env", 2, 3, &deleted),
            at(&again, "reuse.txt", 1, 1, &reused),
            (json!(null), object.clone(), 1, 3, redacted(&tagged)),
            // The token in a commit message, found after all file content.
            at(&removed, &removed, 1, 15, &message),
        ]
    );
    assert_eq!(result["findings"][0]["rule"], "github-pat");
    assert_eq!(result["findings"][0]["fingerprint"], fingerprint(&deleted));
    // Versions: config.env, clean.txt, notes.md twice, copy/notes.md, side.yaml, main.txt,
    // merge.txt, reuse.txt and the tagged object.
    assert_eq!(result["files_scanned"], 10);
    assert_eq!(result["errors"], json!([]));
    assert_eq!(git_state(root), before, "the scan changed .git");

    let run = secrets_in(root, &["--history"], &tokens);
    assert_eq!(run.code, 3);
    assert!(
        run.stdout.contains(&format!(
            "{}:side.yaml:1:6: GitHub App installation token {}\n",
            &sided[..12],
            redacted(&side)
        )),
        "{}",
        run.stdout
    );
}

#[test]
fn a_token_is_reported_at_the_first_commit_it_reaches_each_path_and_the_stash_is_scanned() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x5EC3_415C_0000_0004);
    let [token, stashed] = ["ghp_", "gho_"].map(|prefix| rng.token(prefix));
    let tokens = vec![token.clone(), stashed.clone()];
    repo(root);
    write(root, "a.txt", format!("a {token}\n"));
    git(root, &["add", "a.txt"]);
    git(root, &["commit", "-qm", "a"]);
    let first = head(root);
    // The same token reaches b.txt first in other content, then in a copy of a.txt's version.
    write(root, "b.txt", format!("b\nb {token}\n"));
    git(root, &["add", "b.txt"]);
    git(root, &["commit", "-qm", "b"]);
    let second = head(root);
    write(root, "b.txt", format!("a {token}\n"));
    git(root, &["commit", "-qam", "copy a over b"]);
    // A work-tree change kept only in the stash.
    write(root, "a.txt", format!("a {token}\n{stashed}\n"));
    git(root, &["stash", "-q"]);
    let stash = git(root, &["rev-parse", "refs/stash"]).trim().to_string();

    let run = secrets_in(root, &["--history", "--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    assert_eq!(
        history(&json(&run)),
        vec![
            at(&first, "a.txt", 1, 3, &token),
            at(&second, "b.txt", 2, 3, &token),
            at(&stash, "a.txt", 2, 1, &stashed),
        ]
    );
}

#[test]
fn a_new_password_at_the_same_database_address_is_reported_again() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x5EC3_415C_0000_0009);
    let (old, new) = (rng.entropy(16), rng.entropy(16));
    let tokens = vec![old.clone(), new.clone()];
    // `:/` and `/` are joined at run time so no whole URL with a password is in the source.
    let url = |password: &str| format!("postgres:/{}app:{password}@db.corp/app", "/");
    repo(root);
    write(root, "app.env", format!("DATABASE_URL={}\n", url(&old)));
    git(root, &["add", "app.env"]);
    git(root, &["commit", "-qm", "first password"]);
    let first = head(root);
    write(root, "app.env", format!("DATABASE_URL={}\n", url(&new)));
    git(root, &["commit", "-qam", "rotate the password"]);
    let second = head(root);
    write(
        root,
        "app.env",
        format!("# kept\nDATABASE_URL={}\n", url(&new)),
    );
    git(root, &["commit", "-qam", "same password, moved down"]);

    let run = secrets_in(root, &["--history", "--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    let findings = result["findings"].as_array().unwrap();
    let seen: Vec<(Value, u64)> = findings
        .iter()
        .map(|f| (f["commit"].clone(), f["line"].as_u64().unwrap()))
        .collect();
    assert_eq!(seen, vec![(json!(first), 1), (json!(second), 1)]);
    assert_eq!(findings[0]["fingerprint"], findings[1]["fingerprint"]);
}

#[cfg(unix)]
#[test]
fn a_signature_program_set_by_the_repository_never_runs() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    fs::create_dir(&root).unwrap();
    let token = Rng(0x5EC3_415C_0000_0005).token("ghp_");
    repo(&root);
    write(&root, "a.txt", format!("{token}\n"));
    git(&root, &["add", "a.txt"]);
    git(&root, &["commit", "-qm", "base"]);
    // A commit with a signature header, so showing signatures would call the gpg program.
    let tree = git(&root, &["rev-parse", "HEAD^{tree}"]);
    let parent = head(&root);
    let object = temp.path().join("signed.txt");
    fs::write(
        &object,
        format!(
            "tree {}\nparent {parent}\nauthor T <t@example.invalid> 1767225600 +0000\n\
             committer T <t@example.invalid> 1767225600 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n \
             AAAA\n -----END PGP SIGNATURE-----\n\nsigned\n",
            tree.trim()
        ),
    )
    .unwrap();
    let signed = git(
        &root,
        &[
            "hash-object",
            "-t",
            "commit",
            "-w",
            object.to_str().unwrap(),
        ],
    );
    git(&root, &["update-ref", "refs/heads/main", signed.trim()]);
    let marker = temp.path().join("ran");
    let program = temp.path().join("gpg.sh");
    program::write(
        &program,
        format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
    );
    git(&root, &["config", "log.showSignature", "true"]);
    git(&root, &["config", "gpg.program", program.to_str().unwrap()]);
    // The setup is live: plain `git log` runs the program.
    git(&root, &["log", "-1", "--format=%H"]);
    assert!(
        marker.exists(),
        "the test repository does not call the program"
    );
    fs::remove_file(&marker).unwrap();

    let run = secrets_in(
        &root,
        &["--history", "--json"],
        std::slice::from_ref(&token),
    );
    assert_eq!(run.code, 3, "{}", run.stderr);
    assert!(!marker.exists(), "a repository-configured program ran");
    assert_eq!(
        history(&json(&run)),
        vec![at(&parent, "a.txt", 1, 1, &token)]
    );
}

#[test]
fn a_repository_with_no_commits_is_clean() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let token = Rng(0x5EC3_415C_0000_0002).token("ghp_");
    repo(root);
    write(root, "staged.txt", &token);
    git(root, &["add", "staged.txt"]);
    let run = secrets_in(root, &["--history", "--json"], std::slice::from_ref(&token));
    assert_eq!(run.code, 0, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(result["status"], "no-secrets-found");
    assert_eq!(result["files_scanned"], 0);
}

#[test]
fn a_shallow_clone_is_unknown_unless_a_token_is_found() {
    let temp = tempfile::tempdir().unwrap();
    let origin = temp.path().join("origin");
    fs::create_dir(&origin).unwrap();
    let mut rng = Rng(0x5EC3_415C_0000_0003);
    let [old, new] = ["ghp_", "gho_"].map(|prefix| rng.token(prefix));
    let tokens = vec![old.clone(), new.clone()];
    repo(&origin);
    write(&origin, "old.env", &old);
    git(&origin, &["add", "old.env"]);
    git(&origin, &["commit", "-qm", "old"]);
    git(&origin, &["rm", "-q", "old.env"]);
    write(&origin, "clean.txt", "clean\n");
    git(&origin, &["add", "clean.txt"]);
    git(&origin, &["commit", "-qm", "clean"]);
    let origin = origin.display().to_string();
    git(
        temp.path(),
        &[
            "clone",
            "-q",
            "--no-local",
            "--depth",
            "1",
            &origin,
            "shallow",
        ],
    );
    let shallow = temp.path().join("shallow");

    // The older commit is not here, so a clean result cannot be claimed.
    let run = secrets_in(&shallow, &["--history", "--json"], &tokens);
    assert_eq!(run.code, 2, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(result["status"], "unknown");
    assert_eq!(result["files_scanned"], 1);
    assert_eq!(result["errors"].as_array().unwrap().len(), 1);
    let run = secrets_in(&shallow, &["--history"], &tokens);
    assert_eq!(run.code, 2);
    assert!(
        run.stdout.contains("Not a clean result (exit 2)"),
        "{}",
        run.stdout
    );

    // Findings win.
    write(&shallow, "new.env", &new);
    git(&shallow, &["add", "new.env"]);
    git(&shallow, &["commit", "-qm", "new"]);
    let run = secrets_in(&shallow, &["--history", "--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    assert_eq!(
        history(&json(&run)),
        vec![at(&head(&shallow), "new.env", 1, 1, &new)]
    );
}

#[test]
fn a_missing_object_is_unknown() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    repo(root);
    write(root, "a.txt", "a\n");
    write(root, "b.txt", "b\n");
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "base"]);
    let object = git(root, &["rev-parse", "HEAD:b.txt"]).trim().to_string();
    fs::remove_file(
        root.join(".git/objects")
            .join(&object[..2])
            .join(&object[2..]),
    )
    .unwrap();

    let run = secrets_in(root, &["--history", "--json"], &[]);
    assert_eq!(run.code, 2, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(result["status"], "unknown");
    assert_eq!(result["files_scanned"], 1);
    assert_eq!(result["errors"][0]["path"], "b.txt");
    assert_eq!(result["errors"][0]["commit"], head(root));
}

/// Tags `tree` (a tree holding `dir/t.env` with `token`) that no commit has, and returns the ids
/// of that file and of the `dir` tree.
fn tag_a_tree(root: &Path, token: &str) -> (String, String) {
    repo(root);
    write(root, "a.txt", "a\n");
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "base"]);
    write(root, "dir/t.env", format!("T={token}\n"));
    git(root, &["add", "dir"]);
    let tree = git(root, &["write-tree"]).trim().to_string();
    git(root, &["tag", "tree-tag", &tree]);
    git(root, &["rm", "-rq", "--cached", "dir"]);
    fs::remove_dir_all(root.join("dir")).unwrap();
    let id = |spec: String| git(root, &["rev-parse", &spec]).trim().to_string();
    (id(format!("{tree}:dir/t.env")), id(format!("{tree}:dir")))
}

#[test]
fn a_file_in_a_tree_only_a_tag_reaches_is_scanned() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let token = Rng(0x5EC2_E75A_11CE_0307).token("ghp_");
    let (file, _) = tag_a_tree(root, &token);

    let run = secrets_in(root, &["--history", "--json"], std::slice::from_ref(&token));
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(
        history(&result),
        vec![(json!(null), file, 1, 3, redacted(&token))]
    );
    assert_eq!(result["files_scanned"], 2);
}

#[test]
fn a_missing_tree_only_a_tag_reaches_is_unknown() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let token = Rng(0x5EC2_E75A_11CE_0308).token("ghp_");
    let (_, dir) = tag_a_tree(root, &token);
    fs::remove_file(root.join(".git/objects").join(&dir[..2]).join(&dir[2..])).unwrap();

    let run = secrets_in(root, &["--history", "--json"], &[token]);
    assert_eq!(run.code, 2, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(result["status"], "unknown");
    assert_eq!(result["files_scanned"], 1);
    assert_eq!(result["errors"][0]["path"], dir);
    assert_eq!(result["errors"][0]["commit"], json!(null));
}

#[test]
fn history_takes_no_path_and_needs_a_repository() {
    let temp = tempfile::tempdir().unwrap();
    for args in [&["--history", "."][..], &["--history", "--staged"][..]] {
        let run = secrets_in(temp.path(), args, &[]);
        assert_eq!(run.code, 64, "{args:?}: {}", run.stderr);
    }
    let run = secrets_in(temp.path(), &["--history"], &[]);
    assert_eq!(run.code, 2, "{}", run.stderr);
    assert!(run.stderr.contains("nothing was scanned"), "{}", run.stderr);
}
