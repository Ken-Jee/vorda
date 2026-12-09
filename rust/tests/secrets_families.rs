//! `vorda secrets` key families beyond GitHub: each is found only when its built-in checksum
//! holds, and none is printed.
//!
//! No token is written in this file. Every token is built at run time from a fixed seed by
//! generators written independently of Vorda's code (`secrets_support`).

mod secrets_support;
use secrets_support::*;
use serde_json::Value;

fn rules(result: &Value) -> Vec<(String, String, String)> {
    result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let text = |key: &str| f[key].as_str().unwrap().to_string();
            (text("path"), text("rule"), text("redacted"))
        })
        .collect()
}

#[test]
fn npm_tokens_are_found_only_with_a_valid_checksum() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x5EC2_E75A_11CE_0501);
    let [npmrc, glued, near, case] = ["npm_"; 4].map(|p| rng.token(p));
    // Gitleaks' npm rule ignores case; the checksum does not, so a changed case is not a token.
    let flipped = format!(
        "npm_{}",
        case[4..]
            .chars()
            .map(|c| if c.is_ascii_lowercase() {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            })
            .collect::<String>()
    );
    write(
        root,
        ".npmrc",
        format!("//registry.npmjs.org/:_authToken={npmrc}\n"),
    );
    write(root, "ci.log", format!("token=\"x{glued}\"\n"));
    write(
        root,
        "near.txt",
        format!(
            "{}\n{}\n{flipped}\nnpm_{}\n",
            broken(&near),
            &near[..39],
            "0".repeat(36)
        ),
    );
    let tokens = [npmrc.clone(), glued.clone(), near, case, flipped];
    let run = secrets_in(root, &["--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    assert_eq!(
        rules(&json(&run)),
        [
            (
                "./.npmrc".into(),
                "npm-access-token".into(),
                redacted(&npmrc)
            ),
            (
                "./ci.log".into(),
                "npm-access-token".into(),
                redacted(&glued)
            ),
        ]
    );
    let text = secrets_in(root, &[], &tokens);
    assert!(text.stdout.contains("npm access token"), "{}", text.stdout);
}

/// (line, rule, redacted form) of every finding in one file.
fn lines(result: &Value) -> Vec<(u64, String, String)> {
    result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let text = |key: &str| f[key].as_str().unwrap().to_string();
            (f["line"].as_u64().unwrap(), text("rule"), text("redacted"))
        })
        .collect()
}

#[test]
fn the_test_generators_match_published_vectors() {
    // Microsoft's own Marvin vectors (security-utilities, marvin_tests.rs): 64-bit hashes, of
    // which Marvin32 is the two halves XORed.
    for (seed, hash, data) in [
        (
            0x004F_B61A_001B_DBCC_u64,
            0x30ED_35C1_00CD_3C7D_u64,
            &[][..],
        ),
        (0x004F_B61A_001B_DBCC, 0x48E7_3FC7_7D75_DDC1, &[175][..]),
        (
            0x004F_B61A_001B_DBCC,
            0x7008_F2E8_7E9C_F556,
            &[134, 66, 220, 89][..],
        ),
        (
            0x004F_B61A_001B_DBCC,
            0xE118_47E4_F067_8C41,
            &[171, 66, 126, 168, 209, 15, 199][..],
        ),
    ] {
        assert_eq!(marvin32(data, seed), (hash >> 32) as u32 ^ hash as u32);
    }
    assert_eq!(radix36(u64::from(u32::MAX), 7), "1z141z3");
}

#[test]
fn gitlab_routable_tokens_are_found_only_with_a_valid_checksum() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x5EC2_E75A_11CE_0502);
    let kinds = [
        ("glpat-", "gitlab-pat-routable"),
        ("glrt-", "gitlab-runner-authentication-token-routable"),
        ("glrtr-", "gitlab-runner-authentication-token-routable"),
        ("glagent-", "gitlab-kubernetes-agent-token-routable"),
        ("glwt-", "gitlab-workspace-token-routable"),
        ("gldt-", "gitlab-deploy-token-routable"),
        ("glft-", "gitlab-feed-token-routable"),
        ("glrct-", "gitlab-runner-controller-token-routable"),
    ];
    let mut tokens = Vec::new();
    let mut text = String::new();
    let mut expected = Vec::new();
    for (prefix, rule) in kinds {
        let token = rng.gitlab(prefix, true);
        text.push_str(&format!("token: {token}\n"));
        expected.push((
            expected.len() as u64 + 1,
            rule.to_string(),
            redacted(&token),
        ));
        tokens.push(token);
    }
    // GitLab 17 wrote one dot and no version; glued text on both sides changes nothing.
    let legacy = rng.gitlab("glpat-", false);
    let glued = rng.gitlab("glpat-", true);
    text.push_str(&format!("{legacy}\nx{glued}y\n"));
    for token in [&legacy, &glued] {
        let line = expected.len() as u64 + 1;
        expected.push((line, "gitlab-pat-routable".into(), redacted(token)));
    }
    tokens.extend([legacy, glued]);

    // Near-misses: a changed checksum, an upper-case checksum, a wrong length field and a
    // checksum taken without the prefix. None is a token.
    let near = rng.gitlab("glpat-", true);
    let (body, crc) = near.split_at(near.len() - 7);
    let (head, length) = body.split_at(body.len() - 2);
    let payload = &head["glpat-".len()..];
    let wrong_length = format!("{head}{}", radix36(length.len() as u64 + 1, 2));
    let no_prefix = radix36(u64::from(crc32(&body.as_bytes()["glpat-".len()..])), 7);
    for value in [
        broken(&near),
        format!("{body}{}", crc.to_uppercase()),
        format!(
            "{wrong_length}{}",
            radix36(u64::from(crc32(wrong_length.as_bytes())), 7)
        ),
        format!("{body}{no_prefix}"),
        format!("glpat-{payload}.02.{length}{crc}"),
        "glpat-xxxxxxxxxxxxxxxxxxxx".to_string(),
    ] {
        text.push_str(&format!("near: {value}\n"));
        tokens.push(value);
    }
    tokens.push(near);
    write(root, "gitlab.txt", &text);
    let run = secrets_in(root, &["--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    assert_eq!(lines(&json(&run)), expected);
}

#[test]
fn azure_identifiable_keys_are_found_only_with_a_valid_checksum() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mut rng = Rng(0x5EC2_E75A_11CE_0503);
    // Signature, key bytes, URL-safe, rule, every seed Microsoft's detector tries.
    let services: [(&str, usize, bool, &str, &[&str]); 14] = [
        (
            "+ASt",
            64,
            false,
            "azure-storage-account-key",
            &["Default0"],
        ),
        (
            "ACDb",
            64,
            false,
            "azure-cosmosdb-key",
            &[
                "Encryp00", "MastRO00", "MastRW00", "Resour00", "SysAll00", "SystRO00", "SystRW00",
            ],
        ),
        ("+ABa", 64, false, "azure-batch-key", &["AbAcct00"]),
        ("+AMC", 64, false, "azure-ml-classic-key", &["Classic0"]),
        (
            "APIM",
            64,
            false,
            "azure-apim-key",
            &["Tenant00", "IoTHub00", "Gatewy00", "GitKey00"],
        ),
        (
            "+ASb",
            32,
            false,
            "azure-service-bus-key",
            &["Send0000", "Listen00", "Manage00"],
        ),
        (
            "+AEh",
            32,
            false,
            "azure-event-hubs-key",
            &["Send0000", "Listen00", "Manage00"],
        ),
        (
            "+ARm",
            32,
            false,
            "azure-relay-key",
            &["Send0000", "Listen00", "Manage00"],
        ),
        (
            "AIoT",
            32,
            false,
            "azure-iot-key",
            &["IoTHub00", "DpsKey00", "Device00"],
        ),
        ("AzCa", 32, false, "azure-cache-redis-key", &["Access00"]),
        (
            "AZEG",
            32,
            false,
            "azure-event-grid-key",
            &["SendRecv", "Default0"],
        ),
        (
            "AzFu",
            40,
            true,
            "azure-functions-key",
            &["Functi00", "Master00", "System00"],
        ),
        (
            "AzSe",
            39,
            true,
            "azure-search-key",
            &["Query000", "PAdmin00"],
        ),
        (
            "+ACR",
            39,
            false,
            "azure-container-registry-key",
            &["ACRDflt0"],
        ),
    ];
    let mut tokens = Vec::new();
    let mut text = String::new();
    let mut expected = Vec::new();
    for (signature, len, url_safe, rule, seeds) in services {
        for seed in seeds {
            let key = rng.azure(len, signature, seed, url_safe);
            assert_eq!(
                prefix(&key),
                signature,
                "generator placed {signature} wrongly"
            );
            text.push_str(&format!("AccountKey={key};\n"));
            expected.push((expected.len() as u64 + 1, rule.to_string(), redacted(&key)));
            tokens.push(key);
        }
    }
    // Near-misses: a key checked under another service's seed, one with a changed checksum
    // character, and one whose signature is one place off.
    let wrong_seed = rng.azure(64, "+ABa", "Default0", false);
    // A checksum character that is not the last one, so the key still decodes.
    let key = rng.azure(64, "+ASt", "Default0", false);
    let swap = if &key[81..82] == "A" { "B" } else { "A" };
    let changed = format!("{}{swap}{}", &key[..81], &key[82..]);
    assert!(base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &changed).is_ok());
    let shifted = format!("A{}", &rng.azure(64, "+ASt", "Default0", false)[..87]);
    for value in [wrong_seed, changed, shifted] {
        text.push_str(&format!("near: {value}\n"));
        tokens.push(value);
    }
    write(root, "azure.txt", &text);
    let run = secrets_in(root, &["--json"], &tokens);
    assert_eq!(run.code, 3, "{}", run.stderr);
    assert_eq!(lines(&json(&run)), expected);
}

#[test]
fn a_verified_azure_key_spanning_stream_reads_keeps_its_location() {
    let temp = tempfile::tempdir().unwrap();
    let token = Rng(0x5EC2_E75A_11CE_1810).azure(64, "+ASt", "Default0", false);
    let padding = (1 << 20) - 33;
    write(
        temp.path(),
        "azure.txt",
        format!("{}{token}\n", ".".repeat(padding)),
    );
    let run = secrets_in(temp.path(), &["azure.txt", "--json"], &[token]);
    assert_eq!(run.code, 3);
    let result = json(&run);
    let findings = result["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["rule"], "azure-storage-account-key");
    assert_eq!(findings[0]["line"], 1);
    assert_eq!(findings[0]["column"], padding + 1);
}
