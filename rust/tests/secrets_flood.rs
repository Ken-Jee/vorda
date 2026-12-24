//! A file made of millions of made-up keys cannot use up the memory: findings stop at a limit, the
//! limit is named in `errors`, and what was found is still reported (exit 3).
mod secrets_support;
use secrets_support::*;
use serde_json::Value;
use std::{
    fmt::Write as _,
    fs,
    io::Write as _,
    path::Path,
    process::{Command, Stdio},
};

/// `count` lines that each hold a different value shaped like an AWS access key ID.
fn keys(count: u64) -> String {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut text = String::new();
    for i in 1..=count {
        let bits = u128::from(i).wrapping_mul(0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C835);
        let id: String = (0..16)
            .map(|k| char::from(LETTERS[(bits >> (5 * k + 40)) as usize % 32]))
            .collect();
        writeln!(text, "{}{id}", ["AK", "IA"].concat()).unwrap();
    }
    text
}

fn scan(root: &Path, args: &[&str]) -> (i32, Value) {
    let run = secrets_in(root, args, &[]);
    (run.code, json(&run))
}

fn found(result: &Value) -> usize {
    result["findings"].as_array().unwrap().len()
}

#[test]
fn a_file_of_keys_stops_at_the_limit_and_says_so() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    repo(root);
    fs::write(root.join("a.txt"), keys(250_000)).unwrap();
    fs::write(root.join("b.txt"), keys(3)).unwrap();
    git(root, &["add", "."]);
    // The staged scan reads both files from one git stream, so the second must still line up.
    for args in [["--staged", "--json"], [".", "--json"]] {
        let (code, result) = scan(root, &args);
        assert_eq!(code, 3, "{args:?}");
        assert!((100_000..200_000).contains(&found(&result)), "{args:?}");
        let last = result["findings"].as_array().unwrap().last().unwrap();
        assert!(last["path"].as_str().unwrap().ends_with("b.txt"), "{last}");
        let errors = result["errors"].as_array().unwrap();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0]["path"].as_str().unwrap().ends_with("a.txt"));
        assert!(errors[0]["error"]
            .as_str()
            .unwrap()
            .contains("the rest of it was not checked"));
    }
}

#[test]
fn many_files_of_keys_stop_at_the_scan_limit_and_say_so_once() {
    let temp = tempfile::tempdir().unwrap();
    let text = keys(90_000);
    for i in 0..6 {
        fs::write(temp.path().join(format!("{i}.txt")), &text).unwrap();
    }
    let (code, result) = scan(temp.path(), &[".", "--json"]);
    assert_eq!(code, 3);
    assert_eq!(found(&result), 500_000);
    let errors = result["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0]["error"].as_str().unwrap().contains("not listed"));
}

/// The limit is on what is listed: a file of 400 test keys edited in 1,500 commits is 400 findings,
/// not 600,000, and a new key after them is still found.
#[test]
fn a_long_history_of_the_same_keys_stays_below_the_limit() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    repo(root);
    let all = keys(401);
    let (old, new) = all.split_at(all.trim_end().rfind('\n').unwrap() + 1);
    let mut stream = String::new();
    let mut commit = |n: u64, path: &str, text: &str| {
        writeln!(
            stream,
            "commit refs/heads/main\ncommitter a <a@b.invalid> {} +0000\ndata 1\nx\nM 644 inline {path}\ndata {}\n{text}",
            1_700_000_000 + n,
            text.len()
        )
        .unwrap();
    };
    for n in 0..1_500 {
        commit(n, "tests/keys.txt", &format!("{old}{n}\n"));
    }
    commit(1_500, "src/deploy.sh", new);
    let mut import = Command::new("git")
        .current_dir(root)
        .args(["fast-import", "--quiet"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = import.stdin.take().unwrap();
    input.write_all(stream.as_bytes()).unwrap();
    drop(input);
    assert!(import.wait().unwrap().success());

    let (code, result) = scan(root, &["--history", "--json"]);
    assert_eq!((code, &result["errors"]), (3, &serde_json::json!([])));
    assert_eq!(found(&result), 401);
    let last = result["findings"].as_array().unwrap().last().unwrap();
    assert_eq!(last["path"], "src/deploy.sh");
}
