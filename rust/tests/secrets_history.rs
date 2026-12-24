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

/// A repository whose first commit adds a token and whose second removes it, with the id of the
/// first. The token is only in the history.
fn removed_token(root: &Path, token: &str) -> String {
    fs::create_dir(root).unwrap();
    repo(root);
    write(root, "a.txt", format!("{token}\n"));
    git(root, &["add", "a.txt"]);
    git(root, &["commit", "-qm", "one"]);
    let first = head(root);
    write(root, "a.txt", "clean\n");
    git(root, &["commit", "-qam", "two"]);
    first
}

#[test]
fn a_history_the_repository_cuts_short_is_still_read_whole() {
    let temp = tempfile::tempdir().unwrap();
    let token = Rng(0x5EC3_415C_0000_0021).token("ghp_");
    let commits = |root: &Path| git(root, &["log", "--format=%H"]).lines().count();

    // A graft file that names the last commit without a parent.
    let grafted = temp.path().join("grafted");
    let first = removed_token(&grafted, &token);
    fs::create_dir_all(grafted.join(".git/info")).unwrap();
    fs::write(grafted.join(".git/info/grafts"), head(&grafted)).unwrap();
    assert_eq!(commits(&grafted), 1, "the graft file is not in use");
    let run = secrets_in(
        &grafted,
        &["--history", "--json"],
        std::slice::from_ref(&token),
    );
    assert_eq!(run.code, 3, "{}", run.stderr);
    assert_eq!(
        history(&json(&run)),
        vec![at(&first, "a.txt", 1, 1, &token)]
    );

    // A commit-graph changed to say that no commit has a parent.
    let graphed = temp.path().join("graphed");
    let first = removed_token(&graphed, &token);
    git(&graphed, &["commit-graph", "write", "--reachable"]);
    let path = graphed.join(".git/objects/info/commit-graph");
    let mut graph = fs::read(&path).unwrap();
    // Chunk table entries are a 4-byte name and an 8-byte offset; each commit's row in `CDAT` is
    // its tree (20 bytes), two parents and its date (8 bytes each).
    let entry = (8..).step_by(12).find(|&i| &graph[i..i + 4] == b"CDAT");
    let entry = entry.unwrap();
    let rows = u64::from_be_bytes(graph[entry + 4..entry + 12].try_into().unwrap()) as usize;
    for row in [rows, rows + 36] {
        graph[row + 20..row + 28].copy_from_slice(&[0x70, 0, 0, 0, 0x70, 0, 0, 0]);
    }
    let _ = fs::remove_file(&path);
    fs::write(&path, graph).unwrap();
    assert_eq!(commits(&graphed), 1, "the commit-graph is not in use");
    let run = secrets_in(
        &graphed,
        &["--history", "--json"],
        std::slice::from_ref(&token),
    );
    assert_eq!(run.code, 3, "{}", run.stderr);
    assert_eq!(
        history(&json(&run)),
        vec![at(&first, "a.txt", 1, 1, &token)]
    );
}

#[test]
fn an_encoding_cannot_hide_a_token_in_a_commit_message() {
    let temp = tempfile::tempdir().unwrap();
    let token = Rng(0x5EC3_415C_0000_0022).token("ghp_");
    let message = format!("use {token}");
    let scan_message = |name: &str, commit_encoding: &str, log_encoding: &str, message: &str| {
        let root = temp.path().join(name);
        fs::create_dir(&root).unwrap();
        repo(&root);
        write(&root, "a.txt", "a\n");
        git(&root, &["add", "a.txt"]);
        git(&root, &["config", "i18n.commitEncoding", commit_encoding]);
        git(&root, &["commit", "-qm", message]);
        git(&root, &["config", "i18n.logOutputEncoding", log_encoding]);
        let run = secrets_in(
            &root,
            &["--history", "--json"],
            std::slice::from_ref(&token),
        );
        (run.code, json(&run), head(&root))
    };
    let scan = |name: &str, commit: &str, log: &str| scan_message(name, commit, log, &message);

    // The repository asks for its log in another encoding.
    let (code, result, commit) = scan("log", "UTF-8", "UTF-16");
    assert_eq!(code, 3, "{result}");
    assert_eq!(history(&result), vec![at(&commit, &commit, 1, 5, &token)]);
    // An encoding that keeps ASCII is read as before.
    let (code, result, _) = scan("latin", "ISO-8859-1", "UTF-8");
    assert_eq!((code, &result["errors"]), (3, &json!([])), "{result}");
    // The commit says its message is in an encoding it is not in, so git's conversion turns the
    // token into other characters. The stored message still shows it.
    for encoding in ["IBM037", "CP9030", "CP930", "CP939", "LATIN-GREEK", "none"] {
        let (code, result, commit) = scan(encoding, encoding, "UTF-8");
        assert_eq!((code, &result["errors"]), (3, &json!([])), "{encoding}");
        let expected = vec![at(&commit, &commit, 1, 5, &token)];
        assert_eq!(history(&result), expected, "{encoding}");
    }
    // Between the escape sequences that switch to Japanese characters and back. The last letter of
    // the first one must not be read as part of the key ID, which is found as a whole word only.
    let key = aws_key_id(0x5EC3_415C_0000_0023);
    let japanese = format!("use \x1b$B{key}\x1b(B");
    let (code, result, commit) = scan_message("jis", "ISO-2022-JP", "UTF-8", &japanese);
    assert_eq!((code, &result["errors"]), (3, &json!([])), "{result}");
    let expected = (json!(commit), commit.clone(), 1, 8, "AKIA…".to_string());
    assert_eq!(history(&result), vec![expected]);
}

fn aws_key_id(seed: u64) -> String {
    let mut rng = Rng(seed);
    let letters = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let random = (0..16).map(|_| char::from(letters[rng.next() as usize % 32]));
    ["AK", "IA"].concat() + &random.collect::<String>()
}

/// A message is read as git converts it and as it is stored, but each token in it is one finding.
#[test]
fn a_credential_in_an_encoded_commit_message_is_one_finding() {
    let value = Rng(0x5EC3_415C_0000_0024).entropy(36);
    let export = format!("export DEPLOY_TOKEN={value}");
    for (encoding, message, line) in [
        ("ISO-8859-1", format!("deploy\n\n{export}\n"), 3),
        ("ISO-2022-JP", format!("\x1b$B$\"\x1b(B\n\n{export}\n"), 3),
        // Two values of one name, the first of them after an escape sequence.
        (
            "ISO-2022-JP",
            format!("\x1b(B{export}x\n{export}\n{export}\n"),
            1,
        ),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        repo(root);
        git(root, &["config", "i18n.commitEncoding", encoding]);
        git(root, &["commit", "-q", "--allow-empty", "-m", &message]);
        let run = secrets_in(root, &["--history", "--json"], &[]);
        let result = json(&run);
        assert_eq!((run.code, &result["errors"]), (3, &json!([])), "{result}");
        let lines: Vec<_> = history(&result).iter().map(|found| found.2).collect();
        let expected = if line == 1 { vec![1, 2, 3] } else { vec![line] };
        assert_eq!(lines, expected, "{encoding}: {result}");
    }
}

/// Messages written in EBCDIC. Git converts the commit's own header as if it were EBCDIC too, so
/// it shows only what follows the first empty line in the message, if there is one. It must be
/// named as not checked whatever git shows.
#[test]
fn a_message_git_cannot_convert_is_named_as_not_checked() {
    let messages: [&[u8]; 3] = [
        // "use"
        b"\xa4\xa2\x85",
        // "use", an empty line, "more text"
        b"\xa4\xa2\x85\x25\x25\x94\x96\x99\x85\x40\xa3\x85\xa7\xa3",
        // "use", a line like a commit's author line, an empty line, "more text"
        b"\xa4\xa2\x85\x25\x81\xa4\xa3\x88\x96\x99\x40\x81\x40\x4c\x81\x7c\x82\x4b\
          \x89\x95\xa5\x81\x93\x89\x84\x6e\x40\xf1\xf7\xf0\xf0\xf0\xf0\xf0\xf0\xf0\
          \xf0\x40\x4e\xf0\xf0\xf0\xf0\x25\x25\x94\x96\x99\x85\x40\xa3\x85\xa7\xa3",
    ];
    for (n, message) in messages.iter().enumerate() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        repo(root);
        write(root, "message", message);
        git(root, &["config", "i18n.commitEncoding", "IBM037"]);
        git(root, &["commit", "-q", "--allow-empty", "-F", "message"]);
        let run = secrets_in(root, &["--history", "--json"], &[]);
        let result = json(&run);
        assert_eq!((run.code, &result["status"]), (2, &json!("unknown")), "{n}");
        let errors = result["errors"].as_array().unwrap();
        assert_eq!(errors.len(), 1, "{n}: {errors:?}");
        assert_eq!(errors[0]["commit"], json!(head(root)));
    }
}

/// Git stops at the first zero byte, so it shows one letter of a message in UTF-16. It refuses to
/// make such a commit, but reads one that is built by hand.
#[test]
fn a_message_in_utf_16_is_named_as_not_checked() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    repo(root);
    git(root, &["commit", "-q", "--allow-empty", "-m", "base"]);
    let base = git(root, &["cat-file", "commit", "HEAD"]);
    let (header, _) = base.split_once("\n\n").unwrap();
    let mut commit = format!("{header}\nencoding UTF-16LE\n\n").into_bytes();
    commit.extend("use it".encode_utf16().flat_map(u16::to_le_bytes));
    write(root, "commit", &commit);
    let args = ["hash-object", "--literally", "-w", "-t", "commit", "commit"];
    let id = git(root, &args).trim().to_string();
    git(root, &["update-ref", "HEAD", &id]);
    let run = secrets_in(root, &["--history", "--json"], &[]);
    let result = json(&run);
    assert_eq!((run.code, &result["status"]), (2, &json!("unknown")));
    let errors = result["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0]["commit"], json!(id));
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
