//! `vorda secrets --baseline FILE` and `--write-baseline FILE`: a reviewed list of accepted
//! tokens, keyed on fingerprint and path, that never holds a raw token.
//!
//! Every token is built at run time from a fixed seed (see `secrets_support`), so this file holds
//! nothing a secret scanner or push protection could flag.

mod secrets_support;
use secrets_support::*;
use serde_json::{json, Value};
use std::{fs, path::Path};

fn baseline(file: &Path, accepted: Value) {
    fs::write(
        file,
        serde_json::to_vec_pretty(&json!({
            "schema": "vorda-secrets-baseline/v1",
            "accepted": accepted,
        }))
        .unwrap(),
    )
    .unwrap();
}

fn entry(token: &str, path: &str, reason: &str) -> Value {
    json!({"fingerprint": fingerprint(token), "path": path, "rule": "github-pat", "reason": reason})
}

/// (path relative to the root, accepted) of every finding, in order.
fn verdicts(result: &Value, root: &Path) -> Vec<(String, bool)> {
    let accepted = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["accepted"].as_bool().expect("accepted is set"));
    found(result, root)
        .into_iter()
        .map(|(path, ..)| path)
        .zip(accepted)
        .collect()
}

fn stale(result: &Value) -> Vec<(String, String)> {
    result["baseline"]["stale"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["fingerprint"].as_str().unwrap().to_string(),
                e["path"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn an_accepted_token_passes_where_it_is_and_nowhere_else() {
    let temp = tempfile::tempdir().unwrap();
    let (root, file) = (temp.path().join("tree"), temp.path().join("baseline.json"));
    let mut rng = Rng(0x5EC2_E75A_11CE_0401);
    let [kept, fresh] = ["ghp_", "ghp_"].map(|p| rng.token(p));
    let tokens = [kept.clone(), fresh.clone()];
    write(&root, "a.env", format!("A=1\nT={kept}\n"));
    write(&root, "b.env", format!("T={fresh}\n"));
    baseline(
        &file,
        json!([entry(&kept, "a.env", "test fixture, revoked")]),
    );
    let base = file.to_str().unwrap();

    // Run as `vorda secrets .`: `./a.env` matches the entry's `a.env`.
    let run = secrets_in(&root, &[".", "--baseline", base, "--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(result["status"], "secrets-found");
    assert_eq!(
        verdicts(&result, &root),
        [
            ("./a.env".to_string(), true),
            ("./b.env".to_string(), false)
        ]
    );
    assert_eq!(result["findings"][0]["reason"], "test fixture, revoked");
    assert_eq!(result["baseline"]["accepted"], 1);
    assert_eq!(result["baseline"]["needs_reason"], 0);
    assert!(stale(&result).is_empty());

    // Only accepted tokens left: clean, but still listed. A moved line stays accepted.
    fs::remove_file(root.join("b.env")).unwrap();
    write(&root, "a.env", format!("# moved down\nA=1\n\nT={kept}\n"));
    let run = secrets_in(&root, &["--baseline", base, "--json"], &tokens);
    assert_eq!(run.code, 0, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(result["status"], "no-secrets-found");
    assert_eq!(verdicts(&result, &root), [("./a.env".to_string(), true)]);
    assert_eq!(found(&result, &root)[0].1, 4);
    let text = secrets_in(&root, &["--baseline", base], &tokens);
    assert_eq!(text.code, 0, "{}", text.stderr);
    assert!(text.stdout.contains("accepted"), "{}", text.stdout);

    // The same token in another file is a new finding.
    write(&root, "copy/a.env", format!("T={kept}\n"));
    let run = secrets_in(&root, &["--baseline", base, "--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    assert_eq!(
        verdicts(&json(&run), &root),
        [
            ("./a.env".to_string(), true),
            ("./copy/a.env".to_string(), false)
        ]
    );
}

#[test]
fn an_entry_without_a_reason_accepts_nothing_and_unmatched_entries_are_stale() {
    let temp = tempfile::tempdir().unwrap();
    let (root, file) = (temp.path().join("tree"), temp.path().join("baseline.json"));
    let mut rng = Rng(0x5EC2_E75A_11CE_0402);
    let [unreviewed, gone] = ["ghp_", "ghp_"].map(|p| rng.token(p));
    let tokens = [unreviewed.clone(), gone.clone()];
    write(&root, "a.env", format!("T={unreviewed}\n"));
    baseline(
        &file,
        json!([
            entry(&unreviewed, "a.env", " "),
            entry(&gone, "old.env", "rotated")
        ]),
    );
    let base = file.to_str().unwrap();

    let run = secrets_in(&root, &["--baseline", base, "--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(verdicts(&result, &root), [("./a.env".to_string(), false)]);
    assert_eq!(result["baseline"]["accepted"], 0);
    assert_eq!(result["baseline"]["needs_reason"], 1);
    assert_eq!(
        stale(&result),
        [(fingerprint(&gone), "old.env".to_string())]
    );

    // A stale entry alone is reported, not failed.
    fs::remove_file(root.join("a.env")).unwrap();
    let run = secrets_in(&root, &["--baseline", base], &tokens);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(run.stderr.contains("stale"), "{}", run.stderr);
}

#[test]
fn write_baseline_lists_every_finding_keeps_reasons_and_holds_no_token() {
    let temp = tempfile::tempdir().unwrap();
    let (root, out) = (temp.path().join("tree"), temp.path().join("out"));
    fs::create_dir(&out).unwrap();
    let file = out.join("baseline.json");
    let base = file.to_str().unwrap();
    let mut rng = Rng(0x5EC2_E75A_11CE_0403);
    let [twice, dropped, added, old] = ["ghp_", "gho_", "ghr_", "ghp_"].map(|p| rng.token(p));
    let tokens = [twice.clone(), dropped.clone(), added.clone(), old.clone()];
    write(&root, "z.env", format!("T={twice}\nU={twice}\n"));
    write(&root, "dir/b.yaml", format!("token: {dropped}\n"));

    let run = secrets_in(&root, &["--write-baseline", base, "--json"], &tokens);
    // Written entries have no reason yet, so nothing is accepted.
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(result["baseline"]["needs_reason"], 3);
    let bytes = fs::read(&file).unwrap();
    assert_no_leak(&bytes, &tokens);
    let written: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        written,
        json!({
            "schema": "vorda-secrets-baseline/v1",
            "accepted": [
                {"fingerprint": fingerprint(&dropped), "path": "dir/b.yaml", "rule": "github-oauth", "reason": ""},
                {"fingerprint": fingerprint(&twice), "path": "z.env", "rule": "github-pat", "reason": ""},
            ],
        })
    );
    // Only the named file is written.
    let names: Vec<_> = fs::read_dir(&out)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["baseline.json"]);

    // A reviewer fills one reason and adds a reasoned entry for a token already removed.
    let mut edited = written.clone();
    edited["accepted"][1]["reason"] = json!("fixture for the parser tests");
    edited["accepted"].as_array_mut().unwrap().push(entry(
        &old,
        "legacy.env",
        "rotated 2026-11-01",
    ));
    fs::write(&file, serde_json::to_vec_pretty(&edited).unwrap()).unwrap();
    let run = secrets_in(&root, &["--baseline", base, "--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    assert_eq!(
        verdicts(&json(&run), &root),
        [
            ("./dir/b.yaml".to_string(), false),
            ("./z.env".to_string(), true),
            ("./z.env".to_string(), true),
        ]
    );

    // Rewriting keeps every reason, drops the unreviewed entry that matches nothing, adds the new one.
    fs::remove_file(root.join("dir/b.yaml")).unwrap();
    write(&root, "new.env", format!("T={added}\n"));
    let run = secrets_in(&root, &["--write-baseline", base, "--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(result["baseline"]["accepted"], 2);
    assert_eq!(result["baseline"]["needs_reason"], 1);
    assert_eq!(
        stale(&result),
        [(fingerprint(&old), "legacy.env".to_string())]
    );
    let bytes = fs::read(&file).unwrap();
    assert_no_leak(&bytes, &tokens);
    let rewritten: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        rewritten["accepted"],
        json!([
            entry(&old, "legacy.env", "rotated 2026-11-01"),
            {"fingerprint": fingerprint(&added), "path": "new.env", "rule": "github-refresh-token", "reason": ""},
            {"fingerprint": fingerprint(&twice), "path": "z.env", "rule": "github-pat", "reason": "fixture for the parser tests"},
        ])
    );
}

#[test]
fn a_token_pasted_into_a_baseline_is_never_printed_and_is_removed_on_rewrite() {
    let temp = tempfile::tempdir().unwrap();
    let (root, file) = (temp.path().join("tree"), temp.path().join("baseline.json"));
    let mut rng = Rng(0x5EC2_E75A_11CE_0404);
    let token = rng.token("ghp_");
    let tokens = [token.clone()];
    write(&root, "a.env", format!("T={token}\n"));
    baseline(
        &file,
        json!([entry(&token, "a.env", &format!("was {token}"))]),
    );
    let base = file.to_str().unwrap();

    for args in [&["--baseline", base, "--json"][..], &["--baseline", base]] {
        let run = secrets_in(&root, args, &tokens);
        assert_eq!(run.code, 0, "{}", run.stderr);
    }
    let run = secrets_in(&root, &["--write-baseline", base], &tokens);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_no_leak(&fs::read(&file).unwrap(), &tokens);
}

#[test]
fn one_baseline_serves_the_folder_staged_and_history_scans() {
    let temp = tempfile::tempdir().unwrap();
    let (root, file) = (temp.path().join("repo"), temp.path().join("baseline.json"));
    fs::create_dir(&root).unwrap();
    let base = file.to_str().unwrap();
    let mut rng = Rng(0x5EC2_E75A_11CE_0405);
    let token = rng.token("ghp_");
    let tokens = [token.clone()];
    repo(&root);
    write(&root, "sub/a.env", format!("T={token}\n"));
    git(&root, &["add", "."]);
    git(&root, &["commit", "-qm", "base"]);

    let run = secrets_in(&root, &["--history", "--write-baseline", base], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let mut written: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(written["accepted"][0]["path"], "sub/a.env");
    written["accepted"][0]["reason"] = json!("revoked");
    fs::write(&file, serde_json::to_vec(&written).unwrap()).unwrap();

    write(&root, "sub/a.env", format!("T={token}\nB=2\n"));
    git(&root, &["add", "."]);
    for args in [
        &["--history", "--baseline", base, "--json"][..],
        &["--baseline", base, "--json"],
        &["--staged", "--baseline", base, "--json"],
    ] {
        let run = secrets_in(&root, args, &tokens);
        assert_eq!(run.code, 0, "{args:?}: {}", run.stderr);
        let result = json(&run);
        assert_eq!(result["findings"][0]["accepted"], true, "{args:?}");
        assert_eq!(result["baseline"]["accepted"], 1, "{args:?}");
    }
    // A staged scan reads only changed files, so it reports no stale entries.
    let run = secrets_in(&root, &["--staged", "--baseline", base, "--json"], &tokens);
    assert!(json(&run)["baseline"].get("stale").is_none());
}

#[test]
fn of_two_entries_for_one_token_and_path_the_reviewed_one_wins_and_a_staged_write_drops_nothing() {
    let temp = tempfile::tempdir().unwrap();
    let (root, file) = (temp.path().join("repo"), temp.path().join("baseline.json"));
    fs::create_dir(&root).unwrap();
    let base = file.to_str().unwrap();
    let mut rng = Rng(0x5EC2_E75A_11CE_0407);
    let [token, elsewhere] = ["ghp_", "ghp_"].map(|p| rng.token(p));
    let tokens = [token.clone(), elsewhere.clone()];
    repo(&root);
    write(&root, "a.env", format!("T={token}\n"));
    git(&root, &["add", "."]);
    // The unreviewed entry comes first; `./a.env` and `a.env` are the same path.
    baseline(
        &file,
        json!([
            entry(&token, "a.env", ""),
            entry(&token, "./a.env", "reviewed"),
            entry(&elsewhere, "other.env", ""),
        ]),
    );

    let run = secrets_in(&root, &["--baseline", base, "--json"], &tokens);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(json(&run)["findings"][0]["reason"], "reviewed");

    // A staged scan reads only changed files, so it keeps the entry for a file it did not read.
    let run = secrets_in(&root, &["--staged", "--write-baseline", base], &tokens);
    assert_eq!(run.code, 0, "{}", run.stderr);
    let written: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(
        written["accepted"],
        json!([
            entry(&token, "./a.env", "reviewed"),
            entry(&elsewhere, "other.env", ""),
        ])
    );
}

#[test]
fn a_bad_baseline_stops_the_run_before_anything_is_scanned() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("tree");
    let mut rng = Rng(0x5EC2_E75A_11CE_0406);
    let token = rng.token("ghp_");
    let tokens = [token.clone()];
    write(&root, "a.env", format!("T={token}\n"));
    let bad = |name: &str, contents: &str| {
        let file = temp.path().join(name);
        fs::write(&file, contents).unwrap();
        file.to_str().unwrap().to_string()
    };
    let cases = [
        temp.path()
            .join("missing.json")
            .to_str()
            .unwrap()
            .to_string(),
        bad("not-json.json", "{"),
        bad("schema.json", r#"{"schema": "other", "accepted": []}"#),
        bad(
            "fingerprint.json",
            r#"{"schema": "vorda-secrets-baseline/v1", "accepted": [{"fingerprint": "abc", "path": "a.env", "reason": "x"}]}"#,
        ),
        bad(
            "path.json",
            r#"{"schema": "vorda-secrets-baseline/v1", "accepted": [{"fingerprint": "sha256:0123456789abcdef", "reason": "x"}]}"#,
        ),
    ];
    for (i, file) in cases.iter().enumerate() {
        // A missing file is one `--write-baseline` creates.
        let flags: &[&str] = if i == 0 {
            &["--baseline"]
        } else {
            &["--baseline", "--write-baseline"]
        };
        for &flag in flags {
            let before = fs::read(file).ok();
            let run = secrets_in(&root, &[flag, file, "--json"], &tokens);
            assert_eq!(run.code, 2, "{flag} {file}: {}", run.stderr);
            assert!(run.stdout.is_empty(), "{flag} {file}");
            assert!(run.stderr.contains("nothing was scanned"), "{}", run.stderr);
            assert_eq!(fs::read(file).ok(), before, "{flag} {file} changed");
        }
    }
    #[cfg(unix)]
    {
        let real = temp.path().join("real.json");
        baseline(&real, json!([]));
        let link = temp.path().join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        for flag in ["--baseline", "--write-baseline"] {
            let run = secrets_in(&root, &[flag, link.to_str().unwrap()], &tokens);
            assert_eq!(run.code, 2, "{flag}: {}", run.stderr);
        }
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    }
    for args in [
        &["--baseline"][..],
        &["--write-baseline"],
        &["--baseline", "a.json", "--write-baseline", "b.json"],
    ] {
        let run = secrets_in(&root, args, &tokens);
        assert_eq!(run.code, 64, "{args:?}: {}", run.stderr);
    }
}

#[test]
fn an_entry_matches_the_same_file_named_by_an_absolute_or_parent_path() {
    let temp = tempfile::tempdir().unwrap();
    let (root, file) = (temp.path().join("tree"), temp.path().join("baseline.json"));
    let mut rng = Rng(0x5EC2_E75A_11CE_0408);
    let kept = rng.token("ghp_");
    let tokens = [kept.clone()];
    write(&root, "a.env", format!("T={kept}\n"));
    baseline(&file, json!([entry(&kept, "a.env", "revoked")]));
    let base = file.to_str().unwrap();
    let absolute = root.to_str().unwrap();
    // Entry paths are relative to the folder the scan runs in.
    for path in [absolute, "../tree"] {
        let run = secrets_in(&root, &[path, "--baseline", base, "--json"], &tokens);
        assert_eq!(run.code, 0, "{path}: {}", run.stderr);
        assert_eq!(json(&run)["baseline"]["accepted"], 1, "{path}");
    }
}

#[cfg(unix)]
#[test]
fn a_rewritten_baseline_keeps_its_file_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let (root, file) = (temp.path().join("tree"), temp.path().join("baseline.json"));
    let mut rng = Rng(0x5EC2_E75A_11CE_0409);
    let token = rng.token("ghp_");
    let tokens = [token.clone()];
    write(&root, "a.env", format!("T={token}\n"));
    baseline(&file, json!([]));
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    let run = secrets_in(
        &root,
        &["--write-baseline", file.to_str().unwrap()],
        &tokens,
    );
    assert_eq!(run.code, 3, "{}", run.stderr);
    let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640);
}
