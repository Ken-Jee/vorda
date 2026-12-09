//! `vorda secrets` pattern tier: private keys, AWS, Slack, Stripe, Google, OpenAI, Anthropic,
//! GitHub and GitLab keys, database URLs with a password and JWTs have no checksum, so they are
//! found by shape (and, for an AWS secret access key, by the name it is given) and reported with
//! confidence `pattern`, apart from checksum-verified findings. None is printed.
//!
//! No key is written in this file. Every value is built at run time from a fixed seed.

mod secrets_support;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use secrets_support::*;
use serde_json::Value;

const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn key_id(rng: &mut Rng, prefix: &str) -> String {
    let tail: String = (0..16)
        .map(|_| BASE32[(rng.next() % 32) as usize] as char)
        .collect();
    format!("{prefix}{tail}")
}

/// A PEM body of `lines` 64-character lines, and the lines themselves for the leak check.
fn key_body(rng: &mut Rng, lines: usize) -> (String, Vec<String>) {
    let lines: Vec<String> = (0..lines).map(|_| rng.entropy(64)).collect();
    (lines.join("\n"), lines)
}

/// (path relative to the root, line, column, rule, confidence) of every finding.
fn rows(result: &Value) -> Vec<(String, u64, u64, String, String)> {
    let mut rows: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let path = f["path"].as_str().unwrap().replace('\\', "/");
            let name = path.rsplit('/').next().unwrap().to_string();
            let text = |key: &str| f[key].as_str().unwrap().to_string();
            (
                name,
                f["line"].as_u64().unwrap(),
                f["column"].as_u64().unwrap(),
                text("rule"),
                text("confidence"),
            )
        })
        .collect();
    rows.sort();
    rows
}

fn row(
    name: &str,
    line: u64,
    column: u64,
    rule: &str,
    confidence: &str,
) -> (String, u64, u64, String, String) {
    (name.into(), line, column, rule.into(), confidence.into())
}

#[test]
fn private_keys_and_aws_keys_are_pattern_findings_apart_from_verified_ones() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x9A77_E2A1_0000_0001);
    let (body, mut tokens) = key_body(&mut rng, 6);
    let (id, temporary) = (key_id(&mut rng, "AKIA"), key_id(&mut rng, "ASIA"));
    let (secret, paired) = (rng.entropy(40), rng.entropy(40));
    let ghp = rng.token("ghp_");
    tokens.extend([
        id.clone(),
        temporary.clone(),
        secret.clone(),
        paired.clone(),
        ghp.clone(),
    ]);

    write(
        root,
        "id_rsa",
        format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\n"), // gitleaks:allow (fake test key)
    );
    // The same key inside a JSON string, as in a cloud service-account file.
    write(
        root,
        "service.json",
        format!(
            "{{\n  \"type\": \"x\",\n  \"private_key\": \"-----BEGIN OPENSSH PRIVATE KEY-----\\n{}\\n-----END OPENSSH PRIVATE KEY-----\\n\"\n}}\n",
            body.replace('\n', "\\n")
        ),
    );
    write(
        root,
        "credentials",
        format!("[default]\naws_access_key_id = {id}\naws_secret_access_key = {secret}\n"),
    );
    write(
        root,
        "keys.csv",
        format!("User,Key,Secret\nci,{temporary},{paired}\n"),
    );
    write(root, "gh.env", format!("TOKEN={ghp}\n"));

    let run = secrets_in(root, &["--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(
        rows(&result),
        vec![
            row("credentials", 2, 21, "pattern/aws-access-key-id", "pattern"),
            row(
                "credentials",
                3,
                25,
                "pattern/aws-secret-access-key",
                "pattern"
            ),
            row("gh.env", 1, 7, "github-pat", "verified"),
            row("id_rsa", 1, 1, "pattern/private-key", "pattern"),
            row("keys.csv", 2, 4, "pattern/aws-access-key-id", "pattern"),
            row(
                "keys.csv",
                2,
                25,
                "pattern/aws-secret-access-key",
                "pattern"
            ),
            row("service.json", 3, 19, "pattern/private-key", "pattern"),
        ]
    );
    let findings = result["findings"].as_array().unwrap();
    let print = |name: &str| {
        findings
            .iter()
            .find(|f| f["path"].as_str().unwrap().ends_with(name))
            .unwrap()["fingerprint"]
            .clone()
    };
    // One key, one fingerprint, wherever it is and however its lines are written.
    assert_eq!(print("id_rsa"), print("service.json"));
    // A pattern finding shows no character of the value: its checksum-free tail is the secret.
    for finding in findings.iter().filter(|f| f["confidence"] == "pattern") {
        let shown = finding["redacted"].as_str().unwrap();
        assert!(shown.ends_with('…'), "{shown}");
    }

    let text = secrets_in(root, &[], &tokens);
    assert_eq!(text.code, 3);
    assert_eq!(
        text.stdout.matches("(pattern, not verified)").count(),
        6,
        "{}",
        text.stdout
    );

    // --verified-only keeps the checksum tier alone.
    let verified = secrets_in(root, &["--json", "--verified-only"], &tokens);
    assert_eq!(verified.code, 3, "{}", verified.stderr);
    assert_eq!(
        rows(&json(&verified)),
        vec![row("gh.env", 1, 7, "github-pat", "verified")]
    );
    std::fs::remove_file(root.join("gh.env")).unwrap();
    let clean = secrets_in(root, &["--verified-only"], &tokens);
    assert_eq!(clean.code, 0, "{}", clean.stdout);
}

#[test]
fn placeholders_examples_and_look_alikes_are_quiet() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x9A77_E2A1_0000_0002);
    let hex: String = (0..40)
        .map(|_| b"0123456789abcdef"[(rng.next() % 16) as usize] as char)
        .collect();
    let id = key_id(&mut rng, "AKIA");
    let long = rng.entropy(41);
    let (body, lines) = key_body(&mut rng, 4);
    let mut tokens = lines;
    tokens.extend([id.clone(), long.clone()]);
    let docs_id = ["AKIA", "IOSFODNN7", "EXAMPLE"].concat();
    let docs_secret = ["wJalrXUtnFEMI/K7MDENG/", "bPxRfiCY", "EXAMPLEKEY"].concat();
    write(
        root,
        "docs.md",
        format!(
            "aws_access_key_id = {docs_id}\naws_secret_access_key = {docs_secret}\n\
             -----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----\n\
             -----BEGIN PRIVATE KEY-----\n<your key here>\n-----END PRIVATE KEY-----\n\
             const HEADER = \"-----BEGIN EC PRIVATE KEY-----\";\n"
        ),
    );
    write(
        root,
        "other.txt",
        format!(
            "aws_secret_access_key = {hex}\naws_secret_access_key = {long}\nsession = x{id}\n\
             -----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n\
             -----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            "A".repeat(256)
        ),
    );
    let run = secrets_in(root, &["--json"], &tokens);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert_eq!(json(&run)["findings"], serde_json::json!([]));
}

#[test]
fn sarif_marks_pattern_results_as_warnings_with_their_confidence() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x9A77_E2A1_0000_0003);
    let (id, ghp) = (key_id(&mut rng, "AKIA"), rng.token("ghp_"));
    let tokens = vec![id.clone(), ghp.clone()];
    write(root, "a.env", format!("KEY={id}\nTOKEN={ghp}\n"));
    let run = secrets_in(root, &["--sarif"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let log = json(&run);
    let sarif = &log["runs"][0];
    let rules: Vec<&str> = sarif["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    for id in [
        "pattern/private-key",
        "pattern/aws-access-key-id",
        "pattern/aws-secret-access-key",
        "github-pat",
    ] {
        assert!(rules.contains(&id), "{rules:?}");
    }
    let mut results: Vec<(String, String, String)> = sarif["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let text = |v: &Value| v.as_str().unwrap().to_string();
            (
                text(&r["ruleId"]),
                text(&r["level"]),
                text(&r["properties"]["confidence"]),
            )
        })
        .collect();
    results.sort();
    assert_eq!(
        results,
        vec![
            ("github-pat".into(), "error".into(), "verified".into()),
            (
                "pattern/aws-access-key-id".into(),
                "warning".into(),
                "pattern".into()
            ),
        ]
    );
}

#[test]
fn a_pattern_finding_in_a_baseline_is_accepted_by_fingerprint() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x9A77_E2A1_0000_0004);
    let (body, mut tokens) = key_body(&mut rng, 3);
    let secret = rng.entropy(40);
    tokens.push(secret.clone());
    write(
        root,
        "app/key.pem",
        format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n"), // gitleaks:allow (fake test key)
    );
    write(
        root,
        "app/.env",
        format!("AWS_SECRET_ACCESS_KEY={secret}\n"),
    );
    let base = temp.path().join("baseline.json");
    let base = base.to_str().unwrap();
    let wrote = secrets_in(root, &["app", "--write-baseline", base], &tokens);
    assert_eq!(wrote.code, 3, "{}", wrote.stderr);
    let stored = std::fs::read_to_string(base).unwrap();
    assert_no_leak(stored.as_bytes(), &tokens);
    let mut data: Value = serde_json::from_str(&stored).unwrap();
    for entry in data["accepted"].as_array_mut().unwrap() {
        assert!(entry["rule"].as_str().unwrap().starts_with("pattern/"));
        entry["reason"] = "test key".into();
    }
    std::fs::write(base, data.to_string()).unwrap();
    let run = secrets_in(root, &["app", "--baseline", base], &tokens);
    assert_eq!(run.code, 0, "{}", run.stdout);
}

#[test]
fn verified_only_keeps_pattern_entries_of_a_baseline_as_they_are() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x9A77_E2A1_0000_0005);
    let (id, other, ghp) = (
        key_id(&mut rng, "AKIA"),
        key_id(&mut rng, "AKIA"),
        rng.token("ghp_"),
    );
    let tokens = vec![id.clone(), other.clone(), ghp.clone()];
    write(root, "app/a.env", format!("KEY={id}\nKEY2={other}\n"));
    let base = temp.path().join("baseline.json");
    let base = base.to_str().unwrap();
    let wrote = secrets_in(root, &["app", "--write-baseline", base], &tokens);
    assert_eq!(wrote.code, 3, "{}", wrote.stderr);
    // One pattern entry is reviewed, the other is not.
    let mut data: Value = serde_json::from_str(&std::fs::read_to_string(base).unwrap()).unwrap();
    data["accepted"][0]["reason"] = "test key".into();
    std::fs::write(base, data.to_string()).unwrap();
    let entries = |text: &str| {
        let data: Value = serde_json::from_str(text).unwrap();
        let mut entries = data["accepted"].as_array().unwrap().clone();
        entries.sort_by_key(|e| e["fingerprint"].as_str().unwrap().to_string());
        entries
    };
    let before = entries(&std::fs::read_to_string(base).unwrap());
    assert_eq!(before.len(), 2);

    write(root, "app/gh.env", format!("TOKEN={ghp}\n"));
    let run = secrets_in(
        root,
        &["app", "--verified-only", "--json", "--baseline", base],
        &tokens,
    );
    assert_eq!(run.code, 3, "{}", run.stdout);
    let result = json(&run);
    assert_eq!(result["baseline"]["stale"], serde_json::json!([]));
    assert_eq!(result["findings"].as_array().unwrap().len(), 1);

    let rewrote = secrets_in(
        root,
        &["app", "--verified-only", "--write-baseline", base],
        &tokens,
    );
    assert_eq!(rewrote.code, 3, "{}", rewrote.stderr);
    let after = entries(&std::fs::read_to_string(base).unwrap());
    let rules: Vec<&str> = after.iter().map(|e| e["rule"].as_str().unwrap()).collect();
    assert_eq!(after.len(), 3, "{rules:?}");
    assert!(rules.contains(&"github-pat"), "{rules:?}");
    for entry in &before {
        assert!(after.contains(entry), "{entry}");
    }
}

#[test]
fn slack_stripe_and_google_secrets_are_pattern_findings_with_only_their_prefix_shown() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x9A77_E2A1_0000_0006);
    let digits = |rng: &mut Rng, n: usize| -> String {
        (0..n)
            .map(|_| char::from(b'0' + (rng.next() % 10) as u8))
            .collect()
    };
    // Only the random parts are leak-checked: the prefixes are shown on purpose.
    let (bot, hook, live, restricted, signing, google) = (
        rng.entropy(24),
        rng.entropy(24),
        rng.entropy(24),
        rng.entropy(99),
        rng.entropy(32),
        rng.entropy(35),
    );
    let (team, channel) = (
        rng.entropy(10).to_uppercase(),
        rng.entropy(10).to_uppercase(),
    );
    let (body, mut tokens) = key_body(&mut rng, 4);
    tokens.extend([&bot, &hook, &live, &restricted, &signing, &google].map(|s| s.to_string()));
    let ids = format!("{}-{}", digits(&mut rng, 12), digits(&mut rng, 13));
    // Prefixes are joined at run time so no whole token is in the source.
    let (xoxb, hooks) = (["xo", "xb-"].concat(), ["hooks.", "slack.com/"].concat());
    write(
        root,
        "slack.env",
        format!(
            "SLACK_BOT_TOKEN={xoxb}{ids}-{bot}\nurl = \"https://{hooks}services/T{team}/B{channel}/{hook}\"\n"
        ),
    );
    write(
        root,
        "stripe.py",
        format!(
            "stripe.api_key = \"{}{live}\"\nWEBHOOK = \"{}{signing}\"\n{}{restricted}\n",
            ["sk_", "live_"].concat(),
            ["wh", "sec_"].concat(),
            ["rk_", "test_"].concat()
        ),
    );
    write(
        root,
        "maps.js",
        format!("const key = '{}{google}';\n", ["AI", "za"].concat()),
    );
    write(
        root,
        "sa.json",
        format!(
            "{{\n  \"type\": \"service_account\",\n  \"private_key\": \"-----BEGIN PRIVATE KEY-----\\n{}\\n-----END PRIVATE KEY-----\\n\",\n  \"client_email\": \"app@demo.iam.gserviceaccount.com\"\n}}\n",
            body.replace('\n', "\\n")
        ),
    );

    let run = secrets_in(root, &["--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(
        rows(&result),
        vec![
            row("maps.js", 1, 14, "pattern/google-api-key", "pattern"),
            row(
                "sa.json",
                3,
                19,
                "pattern/gcp-service-account-key",
                "pattern"
            ),
            row("slack.env", 1, 17, "pattern/slack-token", "pattern"),
            row("slack.env", 2, 16, "pattern/slack-webhook-url", "pattern"),
            row("stripe.py", 1, 19, "pattern/stripe-secret-key", "pattern"),
            row(
                "stripe.py",
                2,
                12,
                "pattern/stripe-webhook-secret",
                "pattern"
            ),
            row(
                "stripe.py",
                3,
                1,
                "pattern/stripe-restricted-key",
                "pattern"
            ),
        ]
    );
    let mut shown: Vec<&str> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["redacted"].as_str().unwrap())
        .collect();
    shown.sort_unstable();
    let want = [
        "-----BEGIN PRIVATE KEY-----…".to_string(),
        "AIza…".into(),
        format!("{hooks}services/…"),
        ["rk_", "test_…"].concat(),
        ["sk_", "live_…"].concat(),
        ["wh", "sec_…"].concat(),
        ["xo", "xb-…"].concat(),
    ];
    assert_eq!(shown, want.iter().map(String::as_str).collect::<Vec<_>>());

    let verified = secrets_in(root, &["--verified-only"], &tokens);
    assert_eq!(verified.code, 0, "{}", verified.stdout);
}

#[test]
fn openai_anthropic_github_and_older_gitlab_tokens_are_pattern_findings() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x9A77_E2A1_0000_0007);
    // Only the random parts are leak-checked: the prefixes are shown on purpose.
    let (project, anthropic, id, pat, gitlab, front, back) = (
        rng.entropy(156),
        rng.entropy(93),
        rng.entropy(22),
        rng.entropy(59),
        rng.entropy(20),
        rng.entropy(20),
        rng.entropy(20),
    );
    // A routable GitLab token has a checksum, so it stays a verified finding, not a pattern one.
    let routable = rng.gitlab("glpat-", true);
    let tokens: Vec<String> = [
        &project, &anthropic, &id, &pat, &gitlab, &front, &back, &routable,
    ]
    .map(|s| s.to_string())
    .to_vec();
    // Prefixes are joined at run time so no whole token is in the source.
    let (proj, ant, mark) = (
        ["sk-", "proj-"].concat(),
        ["sk-", "ant-api03-"].concat(),
        ["T3Blbk", "FJ"].concat(),
    );
    let (github, glpat) = (["github", "_pat_"].concat(), ["gl", "pat-"].concat());
    write(
        root,
        "ai.env",
        format!("OPENAI_API_KEY={proj}{project}\nANTHROPIC_API_KEY={ant}{anthropic}AA\n"),
    );
    write(
        root,
        "legacy.py",
        format!("openai.api_key = \"sk-{front}{mark}{back}\"\n"),
    );
    write(
        root,
        "git.env",
        format!("GH_TOKEN={github}{id}_{pat}\nGITLAB_TOKEN={glpat}{gitlab}\nGITLAB_ROUTABLE={routable}\n"),
    );

    let run = secrets_in(root, &["--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(
        rows(&result),
        vec![
            row("ai.env", 1, 16, "pattern/openai-api-key", "pattern"),
            row("ai.env", 2, 19, "pattern/anthropic-api-key", "pattern"),
            row(
                "git.env",
                1,
                10,
                "pattern/github-fine-grained-pat",
                "pattern"
            ),
            row("git.env", 2, 14, "pattern/gitlab-token", "pattern"),
            row("git.env", 3, 17, "gitlab-pat-routable", "verified"),
            row("legacy.py", 1, 19, "pattern/openai-api-key", "pattern"),
        ]
    );
    let mut shown: Vec<&str> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["redacted"].as_str().unwrap())
        .collect();
    shown.sort_unstable();
    let mut want = [
        format!("{github}…"),
        format!("{glpat}…"),
        redacted(&routable),
        "sk-…".to_string(),
        format!("{ant}…"),
        format!("{proj}…"),
    ];
    want.sort_unstable();
    assert_eq!(shown, want.iter().map(String::as_str).collect::<Vec<_>>());

    let verified = secrets_in(root, &["--verified-only", "--json"], &tokens);
    assert_eq!(verified.code, 3, "{}", verified.stderr);
    assert_eq!(
        rows(&json(&verified)),
        vec![row("git.env", 3, 17, "gitlab-pat-routable", "verified")]
    );
}

/// Unpadded base64url, for building a JWT at run time.
fn b64url(text: &str) -> String {
    const URL64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in text.as_bytes().chunks(3) {
        let n = chunk.iter().fold(0u32, |n, &b| n << 8 | u32::from(b)) << (8 * (3 - chunk.len()));
        for i in 0..=chunk.len() {
            out.push(URL64[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

#[test]
fn database_urls_and_jwts_are_pattern_findings_fingerprinted_without_the_password() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x9A77_E2A1_0000_0008);
    let (first, second, mongo, signature) = (
        rng.entropy(16),
        rng.entropy(16),
        rng.entropy(24),
        rng.entropy(43),
    );
    let jwt = [
        b64url(r#"{"alg":"HS256","typ":"JWT"}"#),
        b64url(r#"{"sub":"42","role":"admin"}"#),
        signature.clone(),
    ]
    .join(".");
    let aws = key_id(&mut rng, "AKIA");
    let tokens: Vec<String> = vec![
        first.clone(),
        second.clone(),
        mongo.clone(),
        signature,
        aws.clone(),
    ];
    // `:/` and `/` are joined at run time so no whole URL with a password is in the source.
    let s = ":/".to_string() + "/";
    write(
        root,
        "one.env",
        format!("DATABASE_URL=postgres{s}app:{first}@db.corp:5432/app\nLOCAL=postgres{s}app:devpass1@localhost/app\n"),
    );
    write(
        root,
        "two.env",
        format!("DATABASE_URL=postgres{s}app:{second}@db.corp:5432/app\nTEMPLATE=postgres{s}app:${{DB_PASSWORD}}@db.corp/app\nENCODED=postgres{s}app:%24%7BDB_PW%7D@db.corp/app\nJINJA=postgres{s}app:%7B%7B%20db_pw%20%7D%7D@db.corp/app\n"),
    );
    // A JSON line break before an AWS key ID is a boundary, as it is before other prefixes.
    write(root, "aws.json", format!("{{\"k\": \"x\\n{aws}\"}}\n"));
    write(
        root,
        "config.json",
        format!("{{\"mongo\": \"mongodb+srv{s}svc:{mongo}@c0.ab1cd.mongodb.net/db\", \"token\": \"{jwt}\"}}\n"),
    );

    let run = secrets_in(root, &["--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(
        rows(&result),
        vec![
            row("aws.json", 1, 11, "pattern/aws-access-key-id", "pattern"),
            row("config.json", 1, 12, "pattern/database-url", "pattern"),
            row("config.json", 1, 91, "pattern/jwt", "pattern"),
            row("one.env", 1, 14, "pattern/database-url", "pattern"),
            row("two.env", 1, 14, "pattern/database-url", "pattern"),
        ]
    );
    let field = |path: &str, key: &str| -> String {
        result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["path"].as_str().unwrap().ends_with(path))
            .map(|f| f[key].as_str().unwrap().to_string())
            .collect::<Vec<_>>()
            .join(" ")
    };
    // Two passwords at one address: one fingerprint, of the address alone.
    let address = format!("postgres{s}app@db.corp:5432");
    assert_eq!(field("one.env", "fingerprint"), fingerprint(&address));
    assert_eq!(field("two.env", "fingerprint"), fingerprint(&address));
    assert_eq!(field("one.env", "redacted"), "postgres://…");
    assert_eq!(field("config.json", "redacted"), "mongodb+srv://… eyJ…");

    let verified = secrets_in(root, &["--verified-only", "--json"], &tokens);
    assert_eq!(verified.code, 0, "{}", verified.stderr);
}

/// `len` characters of `alphabet`, for a provider token's random part.
fn chars(rng: &mut Rng, len: usize, alphabet: &[u8]) -> String {
    (0..len)
        .map(|_| alphabet[(rng.next() % alphabet.len() as u64) as usize] as char)
        .collect()
}

#[test]
fn provider_tokens_are_pattern_findings_with_only_their_prefix_shown_and_listed_in_sarif() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x9A77_E2A1_0000_0011);
    let hex = b"0123456789abcdef";
    let letters = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let (shop, hf, docker, grid_a, grid_b, hook_id, hook) = (
        chars(&mut rng, 32, hex),
        chars(&mut rng, 34, letters),
        rng.entropy(27),
        rng.entropy(22),
        rng.entropy(43),
        chars(&mut rng, 19, b"0123456789"),
        rng.entropy(68),
    );
    let short = chars(&mut rng, 31, hex);
    let icon = rng.entropy(32);
    let digest = chars(&mut rng, 32, hex);
    let tokens: Vec<String> = [
        &shop, &hf, &docker, &grid_a, &grid_b, &hook, &short, &icon, &digest,
    ]
    .map(|s| s.to_string())
    .to_vec();
    // Prefixes are joined at run time so no whole token is in the source.
    let (shpat, hf_, dckr, sg) = (
        ["shp", "at_"].concat(),
        ["h", "f_"].concat(),
        ["dckr", "_pat_"].concat(),
        ["S", "G."].concat(),
    );
    let discord = ["discord.com/api/", "webhooks/"].concat();
    write(
        root,
        "app.env",
        format!(
            "SHOPIFY_TOKEN={shpat}{shop}\nHF_TOKEN=\"{hf_}{hf}\"\nSENDGRID_API_KEY={sg}{grid_a}.{grid_b}\n"
        ),
    );
    write(
        root,
        "config.json",
        format!(
            "{{\"docker\": \"{dckr}{docker}\",\n \"hook\": \"https://canary.{discord}{hook_id}/{hook}\"}}\n"
        ),
    );
    // One hex character short, a prefix inside a file name, and an MD5 digest after a prefix in a
    // hashed asset name: none is a token.
    write(
        root,
        "quiet.txt",
        format!("{shpat}{short}\nassets/video.ico-{icon}.png\npublic/assets/ico-{digest}.png\n"),
    );

    let run = secrets_in(root, &["--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let result = json(&run);
    assert_eq!(
        rows(&result),
        vec![
            row("app.env", 1, 15, "pattern/shopify-token", "pattern"),
            row("app.env", 2, 11, "pattern/huggingface-token", "pattern"),
            row("app.env", 3, 18, "pattern/sendgrid-api-key", "pattern"),
            row("config.json", 1, 13, "pattern/docker-hub-token", "pattern"),
            row(
                "config.json",
                2,
                26,
                "pattern/discord-webhook-url",
                "pattern"
            ),
        ]
    );
    let mut shown: Vec<&str> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["redacted"].as_str().unwrap())
        .collect();
    shown.sort_unstable();
    let mut want = [
        format!("{shpat}…"),
        format!("{hf_}…"),
        format!("{sg}…"),
        format!("{dckr}…"),
        format!("{discord}…"),
    ];
    want.sort_unstable();
    assert_eq!(shown, want.iter().map(String::as_str).collect::<Vec<_>>());

    let sarif = secrets_in(root, &["--sarif"], &tokens);
    assert_eq!(sarif.code, 3, "{}", sarif.stderr);
    let log = json(&sarif);
    let rules: Vec<&str> = log["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    for id in [
        "pattern/shopify-token",
        "pattern/vault-token",
        "pattern/xai-api-key",
    ] {
        assert!(rules.contains(&id), "{id} not in {rules:?}");
    }
    assert_eq!(
        rules.len(),
        rules.iter().collect::<std::collections::HashSet<_>>().len()
    );

    let verified = secrets_in(root, &["--verified-only", "--json"], &tokens);
    assert_eq!(verified.code, 0, "{}", verified.stderr);
}

#[test]
fn redacts_literal_credentials_and_encoded_paseto_tokens() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let mut rng = Rng(0x2E04_DB77);
    let password = rng.entropy(24);
    let shell_token = rng.entropy(26);
    let legacy_vault = format!("s.{}", rng.entropy(24));
    let selector = format!("s.{}", rng.entropy(24));
    let host_password = rng.entropy(24);
    let paseto = format!(
        "v4.local.{}.{}",
        URL_SAFE_NO_PAD.encode(rng.bytes(100)),
        URL_SAFE_NO_PAD.encode(br#"{"kid":"a"}"#),
    );
    let encoded = base64::engine::general_purpose::STANDARD.encode(&paseto);
    write(
        dir,
        "setup.txt",
        format!(
            "jdbc:postgresql://db.corp/app?user=reader&password={password}\n\
             export SERVICE_DEPLOY_TOKEN='{shell_token}'\n\
             VAULT_TOKEN={legacy_vault}\n\
             {encoded}\n\
             jdbc:postgresql://db.corp/app?password=%24TOKEN\n\
             export SERVICE_DEPLOY_TOKEN=\x24SERVICE_TOKEN\n\
             v4.local.invalid\n\
             if {selector} == nil {{ return }}\n\
             jdbc:mysql://address=(host=db.corp)(password={host_password})/app?password={password}\n"
        ),
    );
    let run = secrets_in(
        dir,
        &["setup.txt", "--json"],
        &[
            password,
            shell_token,
            legacy_vault,
            paseto,
            encoded,
            host_password,
        ],
    );
    assert_eq!(run.code, 3);
    let result = json(&run);
    let observed: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["line"].as_u64().unwrap(),
                f["rule"].as_str().unwrap(),
                f["decoded"].as_str(),
            )
        })
        .collect();
    assert_eq!(
        observed,
        [
            (1, "pattern/database-url", None),
            (2, "pattern/shell-credential", None),
            (3, "pattern/vault-token", None),
            (4, "pattern/paseto", Some("base64")),
        ]
    );
}

#[test]
fn detects_standalone_legacy_vault_tokens_at_line_boundaries() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let mut rng = Rng(0x2E04_DB77);
    let tokens: Vec<_> = (0..3).map(|_| format!("s.{}", rng.entropy(24))).collect();
    write(dir, "lf.txt", format!("{}\n", tokens[0]));
    write(
        dir,
        "crlf.txt",
        format!("if {} == nil {{ return }}\r\n{}\r\n", tokens[2], tokens[1]),
    );

    let run = secrets_in(dir, &["lf.txt", "crlf.txt", "--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stdout);
    assert_eq!(
        rows(&json(&run)),
        [
            row("crlf.txt", 2, 1, "pattern/vault-token", "pattern"),
            row("lf.txt", 1, 1, "pattern/vault-token", "pattern"),
        ]
    );
}

#[test]
fn placeholder_tokens_and_jdbc_example_hosts_are_quiet() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let mut rng = Rng(0x2E04_DB77);
    let password = rng.entropy(24);
    let overhead_only = URL_SAFE_NO_PAD.encode(rng.bytes(64));
    let sequential = format!("ABCDEF{}", URL_SAFE_NO_PAD.encode(rng.bytes(76)));
    let mut fake_signature = URL_SAFE_NO_PAD.encode(rng.bytes(64));
    fake_signature.replace_range(..6, "ABCDEF");
    let mut fake_public_body = b"{}".to_vec();
    fake_public_body.extend(URL_SAFE_NO_PAD.decode(fake_signature).unwrap());
    let fake_public_body = URL_SAFE_NO_PAD.encode(fake_public_body);
    let all_x = "x".repeat(120);
    let all_a = "A".repeat(100);
    write(
        dir,
        "setup.txt",
        format!(
            "jdbc:postgresql://db.example.com/app?user=reader&password={password}\n\
             v4.local.{overhead_only}\n\
             v4.local.{sequential}\n\
             v4.public.{fake_public_body}\n\
             v4.public.{all_x}\n\
             v2.local.{all_a}\n\
             export GITHUB_TOKEN=YourGitHubTokenGoesHere2024\n\
             MY_API_KEY=ChangeMeToYourRealKey99\n\
             NPM_TOKEN=NpmTokenPlaceholderValue1\n\
             export CI_JOB_TOKEN=/var/run/Secrets/Token1File\n\
             export APP_TOKEN=Abc.Def.Ghi.Jkl.Mno.Pqr.1\n\
             export DEPLOY_TOKEN=Aaaaaa11Aaaaaa11Aaaaaa11\n"
        ),
    );
    let run = secrets_in(dir, &["setup.txt", "--json"], &[password]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(json(&run)["findings"].as_array().unwrap().is_empty());
}

#[test]
fn shell_baseline_accepts_only_the_reviewed_occurrence() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    repo(dir);
    let mut rng = Rng(0xC237_AA61);
    let values = [rng.entropy(26), rng.entropy(26)];
    let baseline = temp.path().join("baseline.json");
    let base = baseline.to_str().unwrap();
    let name = "setup.sh";
    write(dir, name, format!("export DEPLOY_TOKEN='{}'\n", values[0]));
    let run = secrets_in(dir, &[name, "--write-baseline", base, "--json"], &values);
    assert_eq!(run.code, 3, "{}", run.stdout);
    let mut entries: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&baseline).unwrap()).unwrap();
    entries["accepted"][0]["reason"] = "test fixture".into();
    let bytes = serde_json::to_vec(&entries).unwrap();
    assert_no_leak(&bytes, &values);
    std::fs::write(&baseline, bytes).unwrap();

    let statement = format!("export DEPLOY_TOKEN='{}'\n", values[1]);
    write(dir, name, format!("# moved\n{statement}"));
    let run = secrets_in(dir, &[name, "--baseline", base, "--json"], &values);
    assert_eq!(run.code, 0, "{}", run.stdout);
    git(dir, &["add", name]);
    git(dir, &["commit", "-qm", "add shell assignment"]);
    write(dir, name, format!("# moved\n{statement}{statement}"));
    git(dir, &["commit", "-qam", "add a second occurrence"]);

    for mode in [name, "--history"] {
        let run = secrets_in(dir, &[mode, "--baseline", base, "--json"], &values);
        assert_eq!(run.code, 3, "{mode}: {}", run.stdout);
        let parsed = json(&run);
        let hits = parsed["findings"].as_array().unwrap();
        assert_eq!(hits.len(), 2, "{mode}");
        assert_eq!(hits[0]["rule"], "pattern/shell-credential");
        assert_eq!(hits[1]["rule"], "pattern/shell-credential");
        assert_eq!(hits[0]["accepted"], true);
        assert_eq!(hits[1]["accepted"], false);
        assert_ne!(hits[0]["fingerprint"], hits[1]["fingerprint"]);
    }
}

#[test]
fn shell_baseline_keeps_raw_and_decoded_occurrences_separate() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let mut rng = Rng(0xC237_AA61);
    let token = rng.entropy(26);
    let raw = format!("export DEPLOY_TOKEN='{token}'");
    let encoded = base64::engine::general_purpose::STANDARD.encode(&raw);
    let secrets = [token, encoded.clone()];
    let base = dir.join("baseline.json");
    let base_arg = base.to_str().unwrap();

    for (name, reviewed, added, decoded) in [
        ("encoded-first.sh", &encoded, &raw, Some("base64")),
        ("raw-first.sh", &raw, &encoded, None),
    ] {
        write(dir, name, format!("{reviewed}\n"));
        let run = secrets_in(
            dir,
            &[name, "--write-baseline", base_arg, "--json"],
            &secrets,
        );
        assert_eq!(run.code, 3, "{}", run.stdout);
        let mut entries: Value = serde_json::from_slice(&std::fs::read(&base).unwrap()).unwrap();
        entries["accepted"][0]["reason"] = "test fixture".into();
        let bytes = serde_json::to_vec(&entries).unwrap();
        assert_no_leak(&bytes, &secrets);
        std::fs::write(&base, bytes).unwrap();

        for (first, second, reviewed_line) in [(reviewed, added, 1), (added, reviewed, 2)] {
            write(dir, name, format!("{first}\n{second}\n"));
            let run = secrets_in(dir, &[name, "--baseline", base_arg, "--json"], &secrets);
            assert_eq!(run.code, 3, "{name}: {}", run.stdout);
            let result = json(&run);
            let hits = result["findings"].as_array().unwrap();
            assert_eq!(hits.len(), 2, "{name}");
            for hit in hits {
                let original = hit["line"] == reviewed_line;
                assert_eq!(hit["rule"], "pattern/shell-credential", "{name}");
                assert_eq!(hit["accepted"], original, "{name}");
                assert_eq!(hit["decoded"].as_str() == decoded, original, "{name}");
            }
        }
        std::fs::remove_file(&base).unwrap();
    }
}

#[test]
fn provider_rotation_keeps_the_first_shell_baseline_slot() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    repo(dir);
    let mut rng = Rng(0xC237_AA61);
    let values = [
        rng.entropy(26),
        rng.entropy(26),
        rng.entropy(26),
        rng.entropy(140),
    ];
    let baseline = temp.path().join("baseline.json");
    let base = baseline.to_str().unwrap();
    let name = "setup.sh";
    write(dir, name, format!("export DEPLOY_TOKEN='{}'\n", values[0]));
    let run = secrets_in(dir, &[name, "--write-baseline", base, "--json"], &values);
    assert_eq!(run.code, 3, "{}", run.stdout);
    let mut entries: Value = serde_json::from_slice(&std::fs::read(&baseline).unwrap()).unwrap();
    entries["accepted"][0]["reason"] = "test fixture".into();
    let bytes = serde_json::to_vec(&entries).unwrap();
    assert_no_leak(&bytes, &values);
    std::fs::write(&baseline, bytes).unwrap();
    git(dir, &["add", name]);
    git(dir, &["commit", "-qm", "add reviewed assignment"]);

    for (rotation, body) in values[2..].iter().enumerate() {
        write(
            dir,
            name,
            format!(
                "export DEPLOY_TOKEN='sk_live_{body}'\nexport DEPLOY_TOKEN='{}'\n",
                values[1]
            ),
        );
        git(dir, &["add", name]);
        for mode in [name, "--staged", "--history"] {
            if mode == "--history" {
                git(dir, &["commit", "-qm", "rotate the first assignment"]);
            }
            let run = secrets_in(dir, &[mode, "--baseline", base, "--json"], &values);
            assert_eq!(run.code, 3, "{mode}: {}", run.stdout);
            let parsed = json(&run);
            let hits = parsed["findings"].as_array().unwrap();
            assert_eq!(
                hits.len(),
                if mode == "--history" { 3 + rotation } else { 2 },
                "{mode}"
            );
            let second = hits.iter().find(|hit| hit["line"] == 2).unwrap();
            assert_eq!(second["rule"], "pattern/shell-credential");
            assert_eq!(second["accepted"], false, "{mode}");
            assert!(hits
                .iter()
                .any(|hit| hit["rule"] == "pattern/stripe-secret-key"));
        }
    }
}

#[test]
fn detects_signed_public_paseto_with_repetitive_claim() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let message = format!(r#"{{"note":"{}"}}"#, " ".repeat(720));
    // Ed25519 signature of PAE("v4.public.", message, "", ""), made with an ephemeral test key.
    let signature = URL_SAFE_NO_PAD
        .decode("1zruN-AAKHWbbwDEIjVDrwYiSG_u7U4lxzhB-wiG8VyTsOcjcLO2ui-t9FwhHrAsLcVUWdTrXxPUOBP5CHCoCw")
        .unwrap();
    let mut body = message.into_bytes();
    body.extend(signature);
    let token = format!("v4.public.{}", URL_SAFE_NO_PAD.encode(body));
    write(dir, "token.txt", &token);

    let run = secrets_in(dir, &["token.txt", "--json"], &[token]);
    assert_eq!(run.code, 3, "{}", run.stdout);
    assert_eq!(
        rows(&json(&run)),
        [row("token.txt", 1, 1, "pattern/paseto", "pattern")],
    );
}

#[test]
fn detects_opaque_shell_credential_with_one_period() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let mut rng = Rng(0xC237_AA61);
    let token = format!("{}.{}", rng.entropy(20), rng.entropy(20));
    write(dir, "setup.sh", format!("export APP_TOKEN='{token}'\n"));

    let run = secrets_in(dir, &["setup.sh", "--json"], &[token]);
    assert_eq!(run.code, 3, "{}", run.stdout);
    assert_eq!(
        rows(&json(&run)),
        [row(
            "setup.sh",
            1,
            19,
            "pattern/shell-credential",
            "pattern"
        )],
    );
}
