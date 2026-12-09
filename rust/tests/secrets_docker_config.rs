mod secrets_support;
use base64::{engine::general_purpose::STANDARD, Engine};
use secrets_support::*;
use serde_json::{json, Value};

const RULE: &str = "pattern/docker-registry-credential";

fn config(key: &str, value: &str) -> String {
    json!({"auths": {"registry.test": { (key): value }}}).to_string()
}

fn secret(field: &str, payload: &str) -> String {
    format!("kind: Secret\napiVersion: v1\ntype: kubernetes.io/dockerconfigjson\n{field}:\n  .dockerconfigjson: {payload}\n")
}

#[test]
fn reports_inline_credentials_using_registry_host_and_key_only() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let password = ["meadow", "7:q5", "straw"].concat();
    let login = format!("robot:{password}");
    let auth = STANDARD.encode(&login);
    let token = ["pebble", "B7", "frond"].concat();
    let identity = config("identitytoken", &token);
    let registry = config("registrytoken", &token);
    let docker = config("auth", &auth);
    let outer = STANDARD.encode(&docker);
    let json_secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "kubernetes.io/dockerconfigjson",
        "stringData": {".dockerconfigjson": &registry}
    });
    let cases = [
        ("one/config.json", docker, "registry.test (auth)"),
        (
            "two/.dockerconfigjson",
            identity.clone(),
            "registry.test (identitytoken)",
        ),
        ("three.yml", secret("data", &outer), "registry.test (auth)"),
        (
            "four.yaml",
            secret("stringData", &format!("|-\n    {identity}")),
            "registry.test (identitytoken)",
        ),
        (
            "five.json",
            json_secret.to_string(),
            "registry.test (registrytoken)",
        ),
        (
            "six/config.json",
            format!(
                r#"{{"CredsStore":"desktop","Auths":{{"https://index.docker.io/v1/":{{"AUTH":"{auth}"}}}}}}"#
            ),
            "index.docker.io (auth)",
        ),
        (
            "seven/.dockerconfigjson",
            format!(r#"{{"auths":{{"localhost:5000":{{"\u0072egistrytoken":"{token}"}}}}}}"#),
            "localhost:5000 (registrytoken)",
        ),
        (
            "eight.yml",
            format!(
                "kind: ConfigMap\napiVersion: v1\n---\n{}",
                secret("data", &outer)
            ),
            "registry.test (auth)",
        ),
        (
            "nine/config.json",
            format!(
                r#"{{"auths":{{"[2001:db8::1]:5000":{{"auth":"{}\n{}"}}}}}}"#,
                &auth[..8],
                &auth[8..]
            ),
            "[2001:db8::1]:5000 (auth)",
        ),
        (
            "ten/.dockerconfigjson",
            format!(
                r#"{{"credHelpers":{{"registry.test":"pass"}},"auths":{{"registry.test":{{"identitytoken":"{token}"}}}}}}"#
            ),
            "registry.test (identitytoken)",
        ),
    ];
    for (file, content, _) in &cases {
        write(root, file, content);
    }
    let hidden = [password, login, auth, token, outer];
    let run = secrets_in(root, &["--json"], &hidden);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let parsed = json(&run);
    let findings = parsed["findings"].as_array().unwrap();
    assert_eq!(findings.len(), cases.len(), "{}", run.stdout);
    for (file, _, label) in &cases {
        let hit = findings
            .iter()
            .find(|hit| hit["path"].as_str().unwrap().ends_with(*file))
            .unwrap_or_else(|| panic!("missing Docker login in {file}"));
        assert_eq!(hit["rule"], RULE);
        assert_eq!(hit["redacted"], *label);
    }
    let sarif = secrets_in(root, &["--sarif"], &hidden);
    assert_eq!(sarif.code, 3);
    let parsed = json(&sarif);
    let results = parsed["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), cases.len());
    assert!(results.iter().all(|hit| hit["ruleId"] == RULE));
    assert!(results.iter().any(|hit| hit["message"]["text"]
        .as_str()
        .unwrap()
        .ends_with("index.docker.io (auth)")));
    assert_eq!(secrets_in(root, &["--verified-only"], &hidden).code, 0);
}

#[test]
fn helper_entries_are_clean_and_unresolved_configs_are_unchecked() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    for (path, content) in [
        ("a/config.json", r#"{"credsStore":"pass","auths":{"registry.test":{}}}"#.into()),
        ("b/config.json", r#"{"credHelpers":{"registry.test":"secretservice"},"auths":{"registry.test":{"auth":""}}}"#.into()),
        ("c/.dockerconfigjson", config("auth", &STANDARD.encode("robot:"))),
        ("d/config.json", r#"{"auths":null}"#.into()),
        ("e/config.json", r#"{"application":{"auths":{"registry.test":{"identitytoken":"sample"}}}}"#.into()),
        ("f.json", r#"{"type":"kubernetes.io/dockerconfigjson","kind":"ConfigMap"}"#.into()),
    ] {
        write(root, path, content);
    }
    assert_eq!(secrets_in(root, &["--json"], &[]).code, 0);
    let invalid = [
        (
            "a/.dockerconfigjson",
            r#"{"auths":{"registry.test":{"auth":"v"#.into(),
        ),
        ("b/config.json", config("auth", "broken")),
        ("c/config.json", config("auth", &STANDARD.encode("robot"))),
        (
            "d/config.json",
            config("auth", &STANDARD.encode(":${PASSWORD}")),
        ),
        (
            "e/config.json",
            config("auth", &STANDARD.encode("robot:${PASSWORD}")),
        ),
        (
            "f/config.json",
            config("identitytoken", "{{ .Values.registry.token }}"),
        ),
        (
            "g/config.json",
            r#"{"auths":{"registry.test":{"registrytoken":123}}}"#.into(),
        ),
        (
            "h/config.json",
            r#"{"auths":{"registry.test":{"AUTH":"","auth":null}}}"#.into(),
        ),
        ("j.yml", secret("data", "'{{ .Values.registryConfig }}'")),
        ("k.yaml", secret("stringData", "{auths: []}")),
        (
            "l.yml",
            "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/dockerconfigjson\ndata: {}\n".into(),
        ),
        (
            "m/.dockerconfigjson",
            r#"{"auths":{"https://robot:private@registry.test":{"identitytoken":"test"}}}"#.into(),
        ),
    ];
    for (path, content) in &invalid {
        write(root, path, content);
    }
    let run = secrets_in(root, &["--json"], &[]);
    assert_eq!(run.code, 2, "{}", run.stdout);
    let parsed = json(&run);
    assert_eq!(parsed["status"], "unknown");
    assert_eq!(parsed["findings"], json!([]));
    let errors = parsed["errors"].as_array().unwrap();
    assert_eq!(errors.len(), invalid.len(), "{}", run.stdout);
    for (path, _) in invalid {
        assert!(errors
            .iter()
            .any(|hit| hit["path"].as_str().unwrap().ends_with(path)));
    }
}

#[test]
fn unchecked_registry_preserves_independent_findings() {
    let password = ["cattail", "Q7:", "petal"].concat();
    let login = format!("robot:{password}");
    let auth = STANDARD.encode(&login);
    let entry = format!(r#""registry.test":{{"auth":"{auth}"}}"#);
    let hidden = [password, login, auth];
    for other in [
        r#""z.test":{"password":"${REGISTRY_PASSWORD}"}"#,
        r#""a.test":{"username":"{{ user }}"}"#,
        r#""z.test":{"auth":"broken"}"#,
        r#""a.test":{"auth":true}"#,
        r#""z.test":{"identitytoken":[]}"#,
        r#""z.test":{"AUTH":"","auth":null}"#,
        r#""z.test":{"auth":null,"auth":""}"#,
        r#""z.test":[],"z.test":{}"#,
        r#""z.test":42"#,
        r#""${REGISTRY}":{"password":"literal"}"#,
        r#""z.test":{"identitytoken":"two words"}"#,
    ] {
        let content = format!(r#"{{"auths":{{{entry},{other}}}}}"#);
        assert_docker_outcome("config.json", &content, &hidden, true);
    }
    for helper in [
        r#""credsStore":false"#,
        r#""credHelpers":{"z.test":"${HELPER}"}"#,
    ] {
        let content = format!(r#"{{"auths":{{{entry}}},{helper}}}"#);
        assert_docker_outcome("config.json", &content, &hidden, true);
    }
}

#[test]
fn unchecked_pull_secret_preserves_independent_findings() {
    let password = ["thistle", "P3:", "sprig"].concat();
    let login = format!("robot:{password}");
    let auth = STANDARD.encode(&login);
    let content = json!({"auths": {
        "registry.test": {"auth": auth},
        "z.test": {"password": "${REGISTRY_PASSWORD}"}
    }})
    .to_string();
    let outer = STANDARD.encode(&content);
    let string_data = secret("stringData", &format!("|-\n    {content}"));
    let data = secret("data", &outer);
    let hidden = [password, login, auth, outer];
    assert_docker_outcome("pull.yaml", &string_data, &hidden, true);
    assert_docker_outcome("pull.yaml", &data, &hidden, true);
}

#[test]
fn damaged_known_docker_configs_are_unchecked_and_keep_complete_entries() {
    let password = ["sedge", "W9:", "clover"].concat();
    let login = format!("robot:{password}");
    let auth = STANDARD.encode(&login);
    let complete = config("auth", &auth);
    let entry = format!(r#""registry.test":{{"auth":"{auth}"}}"#);
    let truncated = &complete[..complete.len() - 1];
    let hidden = [password, login, auth.clone()];
    for content in [
        truncated.to_string(),
        format!(r#"{{"auths":{{{entry}"#),
        format!("{complete} trailing"),
        format!(r#"{{"auths":{{{entry},"later.test":"#),
        format!(r#"{{"auths":{{{entry},"later.test": nonsense"#),
        format!(r#"{{"auths":{{{entry}}},"credsStore": [}}"#),
        format!("{{\n\"AUTH\\u0053\" : {{ {entry}\n"),
    ] {
        assert_docker_outcome(".docker/config.json", &content, &hidden, true);
    }
    assert_docker_outcome(".dockerconfigjson", truncated, &hidden, true);
    for content in [
        format!(r#"{{"other":{{"auths":{{{entry}}}}},"bad": [}}"#),
        format!(r#"{{"auths":{{"registry.test":{{"auth":"{auth}""#),
        format!(r#"{{"auths":{{{entry},"registry.test":{{"auth":""}}"#),
        format!(r#"{{"auths":{{{entry}}},"Auths":{{"registry.test":"#),
        "[".into(),
    ] {
        assert_docker_outcome(".docker/config.json", &content, &hidden, false);
    }
}

fn assert_docker_outcome(path: &str, content: &str, hidden: &[String], finding: bool) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(root, path, content);
    let code = if finding { 3 } else { 2 };
    let label = "registry.test (auth)";
    let run = secrets_in(root, &["--json"], hidden);
    assert_eq!(run.code, code, "{path}: {}", run.stdout);
    let parsed = json(&run);
    let findings = parsed["findings"].as_array().unwrap();
    assert_eq!(
        findings.len(),
        usize::from(finding),
        "{path}: {}",
        run.stdout
    );
    if finding {
        assert_eq!(findings[0]["rule"], RULE);
        assert_eq!(findings[0]["redacted"], label);
    }
    let errors = parsed["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 1, "{path}: {}", run.stdout);
    assert!(errors[0]["path"].as_str().unwrap().ends_with(path));

    let run = secrets_in(root, &["--sarif"], hidden);
    assert_eq!(run.code, code, "{path}");
    let parsed = json(&run);
    let sarif = &parsed["runs"][0];
    let results = sarif["results"].as_array().unwrap();
    assert_eq!(results.len(), usize::from(finding), "{path}");
    if finding {
        assert_eq!(results[0]["ruleId"], RULE);
        assert!(results[0]["message"]["text"]
            .as_str()
            .unwrap()
            .ends_with(label));
    }
    assert_eq!(sarif["invocations"][0]["executionSuccessful"], false);

    let run = secrets_in(root, &[], hidden);
    assert_eq!(run.code, code, "{path}");
    assert_eq!(run.stdout.contains(label), finding, "{path}");
    assert!(run.stderr.contains("Could not read"), "{path}");
}

#[test]
fn config_json_dispatch_follows_top_level_docker_fields() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let clean = [
        String::new(),
        "null".into(),
        r#"[{"name":"production","url":"https://app.test"}]"#.into(),
        r#"[{"auths":{"registry.test":{"password":"example"}}}]"#.into(),
        r#"{"nested":{"auths":{"registry.test":{}}}}"#.into(),
        r#"{"description":"auths, credsStore, credHelpers"}"#.into(),
        r#"{"ID":1,"id":2}"#.into(),
        r#"{"port": {{ port }}}"#.into(),
        "{\"port\": 80, // application config\n}".into(),
        "\u{feff}{\"port\":80}".into(),
        format!(r#"{{"padding":"{}"}}"#, "x".repeat(4 * 1024 * 1024)),
        r#"{"CredſStore":"pass","ID":1,"id":2}"#.into(),
        r#"{"CredHelpers":{"registry.test":"pass"}}"#.into(),
        r#"{"type":"example","kind":"List","items":"settings"}"#.into(),
    ];
    for (index, content) in clean.iter().enumerate() {
        write(root, &format!("{index}/config.json"), content);
    }
    std::fs::create_dir(root.join("binary")).unwrap();
    std::fs::write(root.join("binary/config.json"), [0xff]).unwrap();
    let run = secrets_in(root, &["--json"], &[]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert_eq!(json(&run)["errors"], json!([]));

    for (name, content) in [
        ("store", r#"{"CREDſSTORE":1}"#),
        ("helper", r#"{"\u0063redHelpers":[]}"#),
        ("auth", r#"{"Auths":["oauth2"]}"#),
        ("ambiguous", r#"{"auths":null,"AUTHS":{}}"#),
    ] {
        write(root, &format!("{name}/config.json"), content);
    }
    let run = secrets_in(root, &["--json"], &[]);
    assert_eq!(run.code, 2, "{}", run.stdout);
    assert_eq!(json(&run)["errors"].as_array().unwrap().len(), 4);
}

#[test]
fn registry_passwords_follow_auth_precedence() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let password = ["orchard", "q2", " wheel"].concat();
    let token = ["juniper", "W9", "seed"].concat();
    let login = format!("ci:{password}");
    let auth = STANDARD.encode(&login);
    let entry = |value: Value| json!({"auths": {"registry.test": value}}).to_string();
    let manifest = |content: &str| secret("stringData", &format!("|-\n    {content}"));
    let inline = entry(json!({"username":"ci","password":password}));
    let raw_auth = base64::engine::general_purpose::STANDARD_NO_PAD.encode(format!(":{password}"));
    let outer = STANDARD.encode(&inline);
    let cases = [
        ("pair/config.json", inline.clone(), Some("password")),
        (
            "password/config.json",
            config("password", &password),
            Some("password"),
        ),
        (
            "case/config.json",
            entry(
                json!({"UserName":"ci","PASSWORD":password,"PASSWORdBackup":"irrelevant","ID":1,"id":2}),
            ),
            Some("password"),
        ),
        (
            "empty-auth/config.json",
            entry(json!({"auth":"","password":password})),
            Some("password"),
        ),
        (
            "null-auth/config.json",
            entry(json!({"auth":null,"password":password})),
            Some("password"),
        ),
        (
            "full/config.json",
            entry(json!({"username":"ci","password":password,"auth":auth})),
            Some("auth"),
        ),
        (
            "empty-effective/config.json",
            entry(json!({"password":password,"auth":STANDARD.encode("ci:")})),
            None,
        ),
        (
            "empty-password/config.json",
            entry(json!({"username":"ci","password":""})),
            None,
        ),
        (
            "null-password/config.json",
            entry(json!({"username":"ci","password":null})),
            None,
        ),
        (
            "bare-user/config.json",
            entry(json!({"username":"ci"})),
            None,
        ),
        (
            "padded.yaml",
            manifest(&config("auth", &STANDARD.encode(format!(":{password}")))),
            Some("auth"),
        ),
        (
            "raw.yaml",
            manifest(&config("auth", &raw_auth)),
            Some("auth"),
        ),
        (
            "empty-user-and-pass.yaml",
            manifest(&config("auth", "Og==")),
            None,
        ),
        ("literal.yaml", manifest(&inline), Some("password")),
        ("encoded.yaml", secret("data", &outer), Some("password")),
        (
            "unicode/config.json",
            config("RegistryToKen", &token),
            Some("registrytoken"),
        ),
        (
            "extra-fields/config.json",
            json!({"kind":"List", "auths":{"registry.test":{"password":password}}}).to_string(),
            Some("password"),
        ),
    ];
    for (path, content, _) in &cases {
        write(root, path, content);
    }
    let hidden = [password, token, login, auth, raw_auth, outer];
    let run = secrets_in(root, &["--json"], &hidden);
    assert_eq!(run.code, 3, "{}", run.stdout);
    let parsed = json(&run);
    assert_eq!(parsed["errors"], json!([]));
    let findings = parsed["findings"].as_array().unwrap();
    assert_eq!(
        findings.len(),
        cases.iter().filter(|(_, _, key)| key.is_some()).count()
    );
    for (file, _, key) in cases {
        let hit = findings
            .iter()
            .find(|hit| std::path::Path::new(hit["path"].as_str().unwrap()).ends_with(file));
        assert_eq!(
            hit.map(|hit| hit["redacted"].as_str().unwrap().to_owned()),
            key.map(|key| format!("registry.test ({key})")),
            "{file}"
        );
    }
    let plain = secrets_in(root, &[], &hidden);
    assert_eq!(plain.code, 3);
    assert!(plain.stdout.contains("registry.test (password)"));

    let invalid = tempfile::tempdir().unwrap();
    for (index, value) in [
        json!({"password":"${PASSWORD}"}),
        json!({"password":"{{ .Values.password }}"}),
        json!({"password":123}),
        json!({"username":[],"password":"example"}),
        json!({"auth":true,"password":"example"}),
    ]
    .into_iter()
    .enumerate()
    {
        write(
            invalid.path(),
            &format!("{index}/config.json"),
            entry(value),
        );
    }
    let run = secrets_in(invalid.path(), &["--json"], &[]);
    assert_eq!(run.code, 2);
    assert_eq!(json(&run)["errors"].as_array().unwrap().len(), 5);
}

#[test]
fn kubernetes_pull_secrets_merge_maps_and_traverse_lists() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let token = ["fir", "G4", " canopy"].concat();
    let pull_config = config("password", &token);
    let encoded = STANDARD.encode(&pull_config);
    let fields = |name: &str, value: &Value| {
        json!({
            "apiVersion":"v1", "kind":"Secret", "type":"kubernetes.io/dockerconfigjson",
            (name): value
        })
    };
    let data = json!({".dockerconfigjson":encoded});
    let string_data = json!({".dockerconfigjson":pull_config});
    let data_secret = fields("data", &data);
    let raw_secret = fields("stringData", &string_data);
    let mut typed_item = raw_secret.clone();
    let object = typed_item.as_object_mut().unwrap();
    object.remove("apiVersion");
    object.remove("kind");
    let list = |kind, items| json!({"apiVersion":"v1","kind":kind,"items":items});
    let mut null_data = raw_secret.clone();
    null_data["data"] = Value::Null;
    let mut null_strings = data_secret.clone();
    null_strings["stringData"] = Value::Null;
    let mut unrelated_key = data_secret.clone();
    unrelated_key["stringData"] = json!({"other":"value"});
    let mut override_data = data_secret.clone();
    override_data["stringData"] = json!({".dockerconfigjson":"{}"});
    let mut override_secret = raw_secret.clone();
    override_secret["data"] = json!({".dockerconfigjson":"invalid base64"});
    let cases = [
        ("null-data.json", null_data.to_string(), 1, 0),
        ("null-string-data.json", null_strings.to_string(), 1, 0),
        ("empty-data.yaml", format!("{}data:\n", secret("stringData", &format!("|-\n    {pull_config}"))), 1, 0),
        ("empty-map.yaml", format!("{}stringData: {{}}\n", secret("data", &encoded)), 1, 0),
        ("alias-null.yaml", format!("{}metadata: {{name: &nothing ~}}\nstringData: *nothing\n", secret("data", &encoded)), 1, 0),
        ("quoted-null.yaml", format!("{}stringData: 'null'\n", secret("data", &encoded)), 0, 1),
        ("other-key.json", unrelated_key.to_string(), 1, 0),
        ("override-clean.json", override_data.to_string(), 0, 0),
        ("override-secret.json", override_secret.to_string(), 1, 0),
        ("generic.json", list("List", json!([data_secret])).to_string(), 1, 0),
        ("typed.json", list("SecretList", json!([typed_item, raw_secret])).to_string(), 2, 0),
        ("typed.yml", format!("apiVersion: v1\nkind: SecretList\nitems:\n  - type: kubernetes.io/dockerconfigjson\n    data:\n      .dockerconfigjson: {encoded}\n"), 1, 0),
        ("nested.json", list("List", json!([list("SecretList", json!([typed_item]))])).to_string(), 1, 0),
        ("empty-list.json", list("List", json!([])).to_string(), 0, 0),
        ("null-list.json", list("SecretList", Value::Null).to_string(), 0, 0),
        ("invalid-generic.json", list("List", json!({"not":"a sequence"})).to_string(), 0, 1),
        ("invalid-typed.yaml", "apiVersion: v1\nkind: SecretList\nitems: '{{ .Values.secrets }}'\n".into(), 0, 1),
        ("invalid-item.json", list("SecretList", json!([true, typed_item])).to_string(), 1, 1),
        ("two-docs.yaml", format!("{}---\n{}", secret("data", &encoded), secret("data", "'{{ .Values.secrets }}'")), 1, 1),
    ];
    for (path, content, _, _) in &cases {
        write(root, path, content);
    }
    let run = secrets_in(root, &["--json"], &[token, encoded]);
    assert_eq!(run.code, 3, "{}", run.stdout);
    let parsed = json(&run);
    for (file, _, findings, errors) in cases {
        assert_eq!(
            parsed["findings"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|hit| {
                    hit["rule"] == RULE
                        && std::path::Path::new(hit["path"].as_str().unwrap()).ends_with(file)
                })
                .count(),
            findings,
            "{file}"
        );
        assert_eq!(
            parsed["errors"]
                .as_array()
                .unwrap()
                .iter()
                .filter(
                    |error| std::path::Path::new(error["path"].as_str().unwrap()).ends_with(file)
                )
                .count(),
            errors,
            "{file}"
        );
    }
}

#[test]
fn docker_logins_follow_staged_history_excludes_and_baselines() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    repo(root);
    let first = ["stalk", "Y5", "leaf"].concat();
    let second = ["petal", "M7", "root"].concat();
    let content = config("registrytoken", &first);
    write(root, "a.txt", &content);
    write(root, ".docker/config.json", &content);
    git(root, &["add", "."]);
    let hidden = [first, second];
    let findings = |args: &[&str]| -> Vec<Value> {
        let run = secrets_in(root, args, &hidden);
        json(&run)["findings"].as_array().unwrap().clone()
    };
    let staged = findings(&["--staged", "--json"]);
    assert_eq!(staged.len(), 1);
    assert_eq!(staged[0]["path"], ".docker/config.json");
    assert!(findings(&["--staged", "--json", "--exclude", ".docker/"]).is_empty());

    let args = ["--staged", "--json", "--write-baseline", "baseline.json"];
    assert_eq!(secrets_in(root, &args, &hidden).code, 3);
    let baseline = root.join("baseline.json");
    let mut entries: Value = serde_json::from_slice(&std::fs::read(&baseline).unwrap()).unwrap();
    entries["accepted"][0]["reason"] = "synthetic registry".into();
    std::fs::write(&baseline, serde_json::to_vec(&entries).unwrap()).unwrap();

    git(root, &["commit", "-qm", "add docker login"]);
    let history = findings(&["--history", "--json"]);
    assert_eq!(history.len(), 1);
    assert_eq!(history[0]["fingerprint"], staged[0]["fingerprint"]);

    write(
        root,
        ".docker/config.json",
        config("registrytoken", &hidden[1]),
    );
    git(root, &["add", ".docker/config.json"]);
    let accepted = secrets_in(
        root,
        &["--staged", "--json", "--baseline", "baseline.json"],
        &hidden,
    );
    assert_eq!(accepted.code, 0);
    assert_eq!(json(&accepted)["findings"][0]["accepted"], true);
    assert_eq!(findings(&["--history", "--json"]).len(), 1);
    git(root, &["commit", "-qm", "rotate docker login"]);
    assert_eq!(findings(&["--history", "--json"]).len(), 2);
}
