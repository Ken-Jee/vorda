//! `vorda secrets` decode layer: a token written in base64, hex, percent-encoding or escapes, or
//! split across joined strings, is found at the start of the encoded text, says how it was
//! decoded, and keeps the fingerprint of the token itself. None is printed.
//!
//! No key is written in this file. Every value is built at run time from a fixed seed.

mod secrets_support;
use base64::Engine;
use secrets_support::*;
use serde_json::Value;

fn b64(text: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(text)
}

/// (file name, line, column, rule, decoded, fingerprint) of every finding.
fn rows(result: &Value) -> Vec<(String, u64, u64, String, String, String)> {
    let mut rows: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let path = f["path"].as_str().unwrap().replace('\\', "/");
            let text = |key: &str| f[key].as_str().unwrap_or("").to_string();
            (
                path.rsplit('/').next().unwrap().to_string(),
                f["line"].as_u64().unwrap(),
                f["column"].as_u64().unwrap(),
                text("rule"),
                text("decoded"),
                text("fingerprint"),
            )
        })
        .collect();
    rows.sort();
    rows
}

#[test]
fn encoded_tokens_are_found_where_the_encoding_starts_with_the_tokens_fingerprint() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0xDEC0_DE00_0000_0001);
    let tokens: Vec<String> = (0..5).map(|_| rng.token("ghp_")).collect();
    let hex: String = tokens[1].bytes().map(|b| format!("{b:02x}")).collect();
    let percent: String = tokens[2].bytes().map(|b| format!("%{b:02X}")).collect();
    write(
        root,
        "auth.txt",
        format!(
            "Authorization: Basic {}\n",
            b64(&format!("x:{}", tokens[0]))
        ),
    );
    write(root, "hex.env", format!("# token\nTOKEN_HEX={hex}\n"));
    write(
        root,
        "query.txt",
        format!("next=https://a.example.com/?t={percent}\n"),
    );
    let (head, tail) = tokens[3].split_at(16);
    write(
        root,
        "app.js",
        format!("const t = \"{head}\" +\n  \"{tail}\";\n"),
    );
    let twice: String = tokens[4].bytes().map(|b| format!("%{b:02X}")).collect();
    write(
        root,
        "k8s.yaml",
        format!("data:\n  url: {}\n", b64(&format!("t={twice}"))),
    );
    let run = secrets_in(root, &[".", "--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let print = |i: usize| fingerprint(&tokens[i]);
    assert_eq!(
        rows(&json(&run)),
        vec![
            (
                "app.js".into(),
                1,
                1,
                "github-pat".into(),
                "joined strings".into(),
                print(3)
            ),
            (
                "auth.txt".into(),
                1,
                22,
                "github-pat".into(),
                "base64".into(),
                print(0)
            ),
            (
                "hex.env".into(),
                2,
                11,
                "github-pat".into(),
                "hex".into(),
                print(1)
            ),
            (
                "k8s.yaml".into(),
                2,
                8,
                "github-pat".into(),
                "base64 then percent".into(),
                print(4)
            ),
            (
                "query.txt".into(),
                1,
                1,
                "github-pat".into(),
                "percent".into(),
                print(2)
            ),
        ]
    );
    let text = secrets_in(root, &["."], &tokens);
    assert!(
        text.stdout.contains(&format!(
            "auth.txt:1:22: GitHub personal access token {} (decoded: base64)",
            redacted(&tokens[0])
        )),
        "{}",
        text.stdout
    );
    let sarif = json(&secrets_in(root, &[".", "--sarif"], &tokens));
    let mut how: Vec<String> = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["properties"]["decoded"].as_str().unwrap().to_string())
        .collect();
    how.sort();
    assert_eq!(
        how,
        [
            "base64",
            "base64 then percent",
            "hex",
            "joined strings",
            "percent"
        ]
    );
}

#[test]
fn a_baseline_entry_accepts_the_token_in_another_encoding_and_a_token_found_as_written_is_not_repeated(
) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0xDEC0_DE00_0000_0002);
    let token = rng.token("ghp_");
    let tokens = vec![token.clone()];
    write(
        root,
        "a.env",
        format!("TOKEN={token}\nAUTH=Basic {}\n", b64(&format!("x:{token}"))),
    );
    let run = secrets_in(root, &[".", "--json"], &tokens);
    let found = rows(&json(&run));
    assert_eq!(
        found,
        vec![(
            "a.env".into(),
            1,
            7,
            "github-pat".into(),
            "".into(),
            fingerprint(&token)
        )]
    );

    let base = root.join("baseline.json");
    let base = base.to_str().unwrap();
    assert_eq!(
        secrets_in(root, &["a.env", "--write-baseline", base], &tokens).code,
        3
    );
    let mut data: Value = serde_json::from_str(&std::fs::read_to_string(base).unwrap()).unwrap();
    data["accepted"][0]["reason"] = "test token".into();
    std::fs::write(base, data.to_string()).unwrap();
    // The same token, now only percent-encoded at the same path.
    let percent: String = token.bytes().map(|b| format!("%{b:02X}")).collect();
    write(
        root,
        "a.env",
        format!("URL=https://a.example.com/?t={percent}\n"),
    );
    let run = secrets_in(root, &["a.env", "--baseline", base, "--json"], &tokens);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert_eq!(json(&run)["findings"][0]["accepted"], true);
}
