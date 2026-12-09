mod secrets_support;
use secrets_support::*;

#[test]
fn config_credentials_are_pattern_findings_across_formats() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let password = ["trout", "7Kite!", "pond"].concat();
    let api_key = Rng(0x9A77_E2A1_0000_0123).entropy(32);
    let encoded = "dHJvdXQ3S2l0ZSFwb25k";
    let cases = [
        ("application.properties", format!("# comment \\\ndatabase.password={password}\n"), 2),
        ("service.properties", format!("directory=C:\\\\\ndatabase.password={password}\n"), 2),
        ("credentials.ini", format!("[default]\ndirectory=C:\\\napi_key: {api_key}\n"), 3),
        (".env.production", format!("# comment \\\nexport DB_PASSWORD='{password}'\n"), 2),
        ("Dockerfile", format!("FROM scratch\nENV APP_MODE=production \\\n    dbPassword={password}\n"), 3),
        ("Containerfile", format!("FROM scratch\nENV DB_PASSWORD=\\\n{password}\n"), 2),
        ("settings.xml", format!("<server><password>{password}&amp;pond</password></server>\n"), 1),
        ("app.xml", format!("<server><password><![CDATA[{password}]]></password></server>\n"), 1),
        (
            "docker-compose.yml",
            format!("services:\n  web:\n    environment:\n      - DB_PASSWORD={password}\n      - CHECK_INTERVAL=5\n"),
            4,
        ),
        ("application.yaml", format!("default: &p '{password}'\ndatabase:\n  password: *p\n"), 3),
        (
            "manifest.yaml",
            format!("apiVersion: v1\ndata:\n  credential: {encoded}\nkind: Secret\n---\napiVersion: v1\nkind: ConfigMap\ndata:\n  credential: {encoded}\n"),
            3,
        ),
    ];
    for (path, contents, _) in &cases {
        write(root, path, contents);
    }
    write(root, "example.txt", format!("DB_PASSWORD={password}\n"));
    write(
        root,
        "env.yaml",
        "password: ${DB_PASSWORD}\napi_key: change-me\ndb_password: ENC[AES256_GCM,data:Cd2Kf0L3,iv:jA1s]\n",
    );
    write(root, "example.ini", "[default]\npassword=changeme\n");
    let values = [password, api_key, encoded.to_string()];
    let run = secrets_in(root, &["--json"], &values);
    assert_eq!(run.code, 3, "{}", run.stderr);
    let parsed = json(&run);
    let findings = parsed["findings"].as_array().unwrap();
    assert_eq!(findings.len(), cases.len(), "{}", run.stdout);
    for (path, _, line) in cases {
        let hit = findings
            .iter()
            .find(|hit| hit["path"].as_str().unwrap().ends_with(path))
            .unwrap_or_else(|| panic!("no finding for {path}"));
        assert_eq!(hit["line"], line);
        assert_eq!(hit["confidence"], "pattern");
    }
    assert_eq!(secrets_in(root, &["--verified-only"], &values).code, 0);
}

#[test]
fn git_scans_use_config_syntax_at_each_path_that_names_a_blob() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    repo(root);
    let password = ["thimble", "5Bay!"].concat();
    let contents = format!("db_password={password}\n");
    write(root, "a.txt", &contents);
    write(root, "b.env", &contents);
    git(root, &["add", "a.txt", "b.env"]);
    let values = [password];
    let assert_config_hit = |mode| {
        let run = secrets_in(root, &[mode, "--json"], &values);
        assert_eq!(run.code, 3, "{}", run.stderr);
        let parsed = json(&run);
        let findings = parsed["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["path"], "b.env");
        assert_eq!(findings[0]["column"], 13);
    };
    assert_config_hit("--staged");
    git(root, &["commit", "-qm", "add config and plain text"]);
    assert_config_hit("--history");

    write(root, "b.env", format!("# moved\n{contents}"));
    git(root, &["commit", "-qam", "move the config setting"]);
    let run = secrets_in(root, &["--history", "--json"], &values);
    assert_eq!(run.code, 3);
    let parsed = json(&run);
    let findings = parsed["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["line"], 1);
}

#[test]
fn unsupported_config_is_a_note_and_tokens_are_still_scanned() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    for (name, content) in [
        ("large.yaml", format!("#{}\n", " ".repeat(4 * 1024 * 1024))),
        (
            "merge.yaml",
            "base: &base {name: app}\nsettings: {<<: *base}\n".into(),
        ),
        (
            "template.yaml",
            "{{- if .Values.enabled }}\npassword: {{ .Values.password }}\n{{- end }}\n".into(),
        ),
        (
            "Dockerfile",
            "# syntax=example.invalid/frontend\nFROM scratch\n".into(),
        ),
        (
            "app.xml",
            "<!DOCTYPE app [<!ENTITY hidden 'x'>]><app/>".into(),
        ),
    ] {
        write(root, name, content);
    }
    write(root, "legacy.env", b"\xff\xfe#\0");
    let run = secrets_in(root, &["--json"], &[]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    let parsed = json(&run);
    assert!(parsed["errors"].as_array().unwrap().is_empty());
    assert_eq!(parsed["config_notes"].as_array().unwrap().len(), 6);
    let token = Rng(42).token("ghp_");
    write(
        root,
        "template.yaml",
        format!("{{{{- if .Values.enabled }}}}\npassword: {{{{ .Values.password }}}}\ntoken: {token}\n{{{{- end }}}}\n"),
    );
    let run = secrets_in(root, &["template.yaml", "--json"], &[token]);
    assert_eq!(run.code, 3);

    let report = json(&run);
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    assert!(report["errors"].as_array().unwrap().is_empty());
    assert_eq!(report["config_notes"].as_array().unwrap().len(), 1);

    write(
        root,
        "settings.yaml",
        "bad: [\nid-token: write\n# set password=hunter22\n",
    );
    let run = secrets_in(root, &["settings.yaml", "--json"], &[]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert_eq!(json(&run)["config_notes"].as_array().unwrap().len(), 1);

    repo(root);
    git(root, &["add", "."]);
    let staged = secrets_in(root, &["--staged", "--json"], &[]);
    assert_eq!(staged.code, 3);
    assert!(json(&staged)["errors"].as_array().unwrap().is_empty());
    assert_eq!(json(&staged)["config_notes"].as_array().unwrap().len(), 7);
}

#[test]
fn public_doctype_and_properties_continuations_are_scanned() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let password = ["trout", "7Kite!", "pond"].concat();
    write(root, "check.xml", format!("<!DOCTYPE server PUBLIC \"-//Example//DTD//EN\" \"https://example.invalid/dtd\"><server><password>{password}</password></server>"));
    write(
        root,
        "app.properties",
        "sql=select \\\n  * from users\npassword=trout\\\n  7Kite!pond\n",
    );
    let run = secrets_in(root, &["--json"], &[password]);
    assert_eq!(run.code, 3, "{}", run.stdout);
    let parsed = json(&run);
    assert_eq!(
        parsed["findings"].as_array().unwrap().len(),
        2,
        "{}",
        run.stdout
    );
    assert!(parsed["config_notes"].as_array().unwrap().is_empty());
}

#[test]
fn config_placeholders_and_sample_env_files_are_not_credentials() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    for suffix in ["example", "sample", "template"] {
        write(
            root,
            &format!(".env.{suffix}"),
            "password=trout7Kite!pond\n",
        );
    }
    write(root, ".env", "A_PASSWORD=@db.password@\nB_TOKEN=__API_TOKEN__\nC_PASSWORD=REPLACE_ME_123\nD_PASSWORD=CHANGE_ME_123\nE_TOKEN=X-CSRF-TOKEN\nF_TOKEN=X-Auth-Token\nG_PASSWORD=TODO_fill_me_in_9\nH_TOKEN=sk_test_your_key_here\n");
    let run = secrets_in(root, &["--json"], &[]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(json(&run)["findings"].as_array().unwrap().is_empty());
}

#[test]
fn existing_env_baseline_still_accepts_a_config_credential() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("tree");
    std::fs::create_dir(&root).unwrap();
    repo(&root);
    let value = Rng(0x2E04_DB77).entropy(28);
    write(&root, ".env", format!("export SERVICE_API_KEY='{value}'\n"));
    git(&root, &["add", ".env"]);

    let baseline = tmp.path().join("baseline.json");
    std::fs::write(
        &baseline,
        br#"{
        "schema": "vorda-secrets-baseline/v1",
        "accepted": [{
            "path": ".env",
            "rule": "pattern/config-credential",
            "fingerprint": "sha256:7e6f02722d19a1fc",
            "reason": "test fixture"
        }]
    }"#,
    )
    .unwrap();
    let assert_accepted = |mode: &str| {
        let run = secrets_in(
            &root,
            &[mode, "--baseline", baseline.to_str().unwrap(), "--json"],
            std::slice::from_ref(&value),
        );
        assert_eq!(run.code, 0, "{mode}: {}", run.stdout);
        let parsed = json(&run);
        let hits = parsed["findings"].as_array().unwrap();
        assert_eq!(hits.len(), 1, "{mode}");
        assert_eq!(hits[0]["rule"], "pattern/config-credential");
        assert_eq!(hits[0]["accepted"], true);
    };
    assert_accepted(".env");
    assert_accepted("--staged");
    git(&root, &["commit", "-qm", "add env assignment"]);
    assert_accepted("--history");
}

#[test]
fn config_baseline_is_portable_and_scoped_to_name_occurrence_and_path() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("tree");
    std::fs::create_dir(&root).unwrap();
    let file = tmp.path().join("baseline.json");
    let base = file.to_str().unwrap();
    let values = ["trout7Kite!pond".to_string(), "perch9Sky!lake".to_string()];
    write(&root, "app.properties", "password=trout7Kite!pond\n");
    let first = secrets_in(&root, &["--json"], &values);
    let fp = json(&first)["findings"][0]["fingerprint"].clone();
    write(
        &root,
        "app.properties",
        "# inserted\npassword=trout7Kite!pond\n",
    );
    let moved = secrets_in(&root, &["--write-baseline", base, "--json"], &values);
    assert_eq!(json(&moved)["findings"][0]["fingerprint"], fp);
    let mut entries: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    entries["accepted"][0]["reason"] = "test fixture".into();
    std::fs::write(&file, serde_json::to_vec(&entries).unwrap()).unwrap();
    assert_eq!(
        secrets_in(&root, &["--baseline", base, "--json"], &values).code,
        0
    );
    write(
        &root,
        "app.properties",
        "# inserted\npassword=perch9Sky!lake\n",
    );
    let changed = secrets_in(&root, &["--baseline", base, "--json"], &values);
    assert_eq!(changed.code, 0);
    assert_eq!(json(&changed)["findings"][0]["fingerprint"], fp);
    // A second occurrence cannot be covered by the first setting's acceptance.
    write(
        &root,
        "app.properties",
        "password=trout7Kite!pond\npassword=perch9Sky!lake\n",
    );
    let duplicate = secrets_in(&root, &["--baseline", base, "--json"], &values);
    assert_eq!(duplicate.code, 3);
    let parsed = json(&duplicate);
    let hits = parsed["findings"].as_array().unwrap();
    assert_eq!(hits.len(), 2);
    assert_ne!(hits[0]["fingerprint"], hits[1]["fingerprint"]);
    write(&root, "other.properties", "password=trout7Kite!pond\n");
    assert_eq!(
        secrets_in(
            &root,
            &["other.properties", "--baseline", base, "--json"],
            &values
        )
        .code,
        3
    );
    // A new checkout and empty home must reuse the baseline without writing a key.
    let checkout = tempfile::tempdir().unwrap();
    write(
        checkout.path(),
        "app.properties",
        "password=perch9Sky!lake\n",
    );
    let home = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_vorda"))
        .current_dir(checkout.path())
        .env("HOME", home.path())
        .env("XDG_DATA_HOME", home.path())
        .env("LOCALAPPDATA", home.path())
        .env("VORDA_HOME", home.path())
        .args(["secrets", "--baseline", base, "--json"])
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_no_leak(&output.stdout, &values);
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
}

#[cfg(unix)]
#[test]
fn a_non_utf8_basename_keeps_its_config_extension() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let password = ["trout", "7Kite!", "pond"].concat();
    let path = root.join(OsStr::from_bytes(b"\xff.env"));
    std::fs::write(path, format!("DB_PASSWORD={password}\n")).unwrap();
    let run = secrets_in(root, &["--json"], &[password]);
    assert_eq!(run.code, 3, "{}", run.stdout);
    assert_eq!(json(&run)["findings"].as_array().unwrap().len(), 1);
}

#[test]
fn workflow_expressions_and_braces_in_comments_do_not_hide_env_passwords() {
    let tmp = tempfile::tempdir().unwrap();
    let password = ["trout", "7Kite!pond"].concat();
    write(tmp.path(), ".github/workflows/check.yml", format!(
        "# {{{{ comment\nname: Check\non: push\nenv:\n  DB_PASSWORD: {password}\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo '${{{{ github.sha }}}}'\n"));
    let run = secrets_in(tmp.path(), &["--json"], &[password]);
    assert_eq!(run.code, 3, "{}", run.stdout);
    let parsed = json(&run);
    assert_eq!(parsed["findings"].as_array().unwrap().len(), 1);
    assert_eq!(parsed["findings"][0]["rule"], "pattern/config-credential");
    assert!(parsed["config_notes"].as_array().unwrap().is_empty());
}

#[test]
fn unparsed_configs_with_literals_are_unknown_in_folder_and_git_scans() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let cases = [
        (
            "hidden.xml",
            "<!DOCTYPE app [<!ENTITY hidden 'x'>]><app><password>hunter2</password></app>".into(),
        ),
        (
            "broken.yaml",
            "bad: [\npassword: hunter2 trailing\n".to_string(),
        ),
        (
            "template.yaml",
            "{{{{- if .Values.enabled }}}}\npassword: hunter2\n{{{{- end }}}}\n"
                .replace("{{{{", "{{")
                .replace("}}}}", "}}"),
        ),
        (
            "Dockerfile",
            "# syntax=custom/frontend\nFROM scratch\nENV MODE=production password=hunter2\n".into(),
        ),
        (
            "large.env",
            format!(
                "#{}\npassword=hunter2\n",
                " ".repeat(4 * 1024 * 1024 + 1024)
            ),
        ),
        ("invalid.env", "#\u{fffd}\npassword=hunter2\n".into()),
    ];
    for (name, content) in cases {
        if name == "invalid.env" {
            write(root, name, b"#\xff\npassword=hunter2\n");
        } else {
            write(root, name, content);
        }
        let run = secrets_in(root, &[name, "--json"], &["hunter2".into()]);
        assert_eq!(run.code, 2, "{name}: {}", run.stdout);
        assert_eq!(json(&run)["errors"].as_array().unwrap().len(), 1);
    }
    repo(root);
    git(root, &["add", "."]);
    let staged = secrets_in(root, &["--staged", "--json"], &["hunter2".into()]);
    assert_eq!(staged.code, 2, "{}", staged.stdout);
    assert_eq!(json(&staged)["errors"].as_array().unwrap().len(), 6);
    git(root, &["commit", "-qm", "unparsed configs"]);
    let history = secrets_in(root, &["--history", "--json"], &["hunter2".into()]);
    assert_eq!(history.code, 2, "{}", history.stdout);
    assert_eq!(json(&history)["errors"].as_array().unwrap().len(), 6);
}
