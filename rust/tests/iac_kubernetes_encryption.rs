//! Provider order controls new writes. A later identity provider can still read old data.
use serde_json::Value;
use std::process::Command;

const HEADER: &str =
    "apiVersion: apiserver.config.k8s.io/v1\nkind: EncryptionConfiguration\nresources:\n";
const KMS: &str = "kms: {apiVersion: v2, name: example, endpoint: 'unix:///run/encrypt.sock'}";

fn scan(rules: &str) -> (i32, Value) {
    scan_config(&format!("{HEADER}{rules}\n"))
}

fn scan_config(yaml: &str) -> (i32, Value) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("config.yaml"), yaml).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .current_dir(dir.path())
        .args(["--state", "state", "iac", "config.yaml", "--json"])
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.contains("DO_NOT_PRINT"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("DO_NOT_PRINT"));
    (
        output.status.code().unwrap(),
        serde_json::from_str(&stdout).unwrap(),
    )
}

#[test]
fn only_the_write_provider_controls_secret_encryption() {
    for selector in [
        "secrets",
        "secrets.",
        "configmaps., secrets",
        "configmaps, secrets",
        "'*.apps', '*.'",
        "'*.'",
        "'*.*'",
    ] {
        let (code, doc) = scan(&format!(
            "- resources: [{selector}]\n  providers:\n  - identity: {{}}\n  - {KMS}"
        ));
        assert_eq!(code, 3, "{doc}");
        assert_eq!(doc["findings"].as_array().unwrap().len(), 1);
        let row = &doc["findings"][0];
        assert_eq!(row["rule"], "unencrypted-secrets");
        assert_eq!(row["line"], 6);
        assert_eq!(row["severity"], "high");
        assert_eq!(row["setting"], "identity");
        assert!(row["message"].as_str().unwrap().contains("new"));
        assert_eq!(doc["unchecked"].as_array().unwrap().len(), 0);
    }
}

#[test]
fn a_read_fallback_or_a_later_wildcard_does_not_override_a_specific_provider() {
    for rules in [
        format!("- resources: [secrets]\n  providers:\n  - {KMS}\n  - identity: {{}}"),
        format!("- resources: [secrets]\n  providers:\n  - {KMS}\n- resources: ['*.*']\n  providers: [{{identity: {{}}}}]"),
        "- resources: [events]\n  providers: [{identity: {}}]".into(),
        "- resources: ['*.apps', secrets.other.example]\n  providers: [{identity: {}}]".into(),
        "- resources: [secrets]\n  providers:\n  - aesgcm: {keys: [{name: one, secret: DO_NOT_PRINT}]}\n  - identity: {}".into(),
    ] {
        let (code, doc) = scan(&rules);
        assert_eq!(code, 0, "{doc}");
        assert_eq!(doc["files_scanned"], 1, "{doc}");
        assert!(doc["findings"].as_array().unwrap().is_empty());
        assert!(doc["unchecked"].as_array().unwrap().is_empty());
    }
}

#[test]
fn a_secret_exemption_precedes_wildcards_for_other_writes() {
    let (code, doc) = scan(&format!(
        "- resources: [secrets]
  providers: [{{identity: {{}}}}]
- resources: ['*.']
  providers: [{{{KMS}}}]
- resources: ['*.*']
  providers: [{{aescbc: {{keys: [{{name: one, secret: DO_NOT_PRINT}}]}}}}]"
    ));
    assert_eq!(code, 3, "{doc}");
    assert_eq!(doc["findings"].as_array().unwrap().len(), 1);
    assert_eq!(doc["findings"][0]["line"], 5);
    assert!(doc["unchecked"].as_array().unwrap().is_empty());
}

#[test]
fn bad_provider_lists_are_unchecked_without_disclosing_their_contents() {
    for value in [
        "null",
        "[]",
        "{}",
        "identity",
        "[null]",
        "[{}]",
        "[{identity: null}]",
        "[{identity: []}]",
        "[{identity: {unexpected: DO_NOT_PRINT}}]",
        "[{identity: {}, kms: {}}]",
        "[{'{{ kind }}': {}}]",
        "[{unknown: {}}]",
        "[{identity: {}}, {unknown: DO_NOT_PRINT}]",
        "[{aesgcm: DO_NOT_PRINT}]",
        "[{kms: {name: DO_NOT_PRINT}}]",
        "[{kms: {name: example, endpoint: null}}]",
        "[{kms: {name: example, endpoint: []}}]",
        "[{identity: {}}, {secretbox: {keys: []}}]",
        "[{aesgcm: {keys: [null]}}]",
        "[{aescbc: {keys: [{name: DO_NOT_PRINT}]}}]",
        "[{aescbc: {keys: [{name: example, secret: []}]}}]",
        "[{secretbox: {keys: [{name: example, secret: ''}]}}]",
    ] {
        let (code, doc) = scan(&format!("- resources: [secrets]\n  providers: {value}"));
        assert_eq!(code, 2, "{value}: {doc}");
        assert_eq!(doc["findings"].as_array().unwrap().len(), 0);
        assert_eq!(doc["unchecked"].as_array().unwrap().len(), 1);
    }
}

#[test]
fn ambiguous_or_unreadable_secret_rules_do_not_become_findings() {
    for selectors in [
        "[]",
        "[secrets, '*.*']",
        "[secrets, secrets]",
        "[secrets, Secrets]",
        "[secrets, apiserveripinfo]",
        "[secrets, serviceipallocations]",
        "[secrets, servicenodeportallocations]",
        "[secrets, '*.apps', deployments.apps]",
        "[deployments.apps, '*.apps', secrets]",
        "[secrets, events.events.k8s.io]",
        "[secrets, jobs.extensions]",
        "[events, '*.']",
        "['*.*', '*.apps']",
        "['*.', configmaps.]",
        "['*']",
        "['${resources}']",
        "[null]",
        "secrets",
        "[{name: secrets}]",
    ] {
        let (code, doc) = scan(&format!(
            "- resources: {selectors}\n  providers: [{{identity: {{}}}}]"
        ));
        assert_eq!(code, 2, "{selectors}: {doc}");
        assert_eq!(doc["files_scanned"], 1);
        assert_eq!(doc["unchecked"].as_array().unwrap().len(), 1);
        assert!(doc["findings"].as_array().unwrap().is_empty());
    }
    let (code, doc) = scan("- resources: ['*.*']\n  providers: [{identity: {}}]\n- resources: [secrets]\n  providers: [{identity: {}}]");
    assert_eq!(code, 2, "{doc}");
    assert_eq!(doc["files_scanned"], 1);
    assert_eq!(doc["unchecked"].as_array().unwrap().len(), 1);
    assert!(doc["findings"].as_array().unwrap().is_empty());
}

#[test]
fn the_api_group_matters_and_identity_first_stays_plain_with_more_readers() {
    let (code, doc) = scan(&format!(
        "- resources: [secrets]\n  providers:\n  - identity: {{}}\n  - {KMS}\n  - aescbc: {{keys: [{{name: key, secret: DO_NOT_PRINT}}]}}\n---\napiVersion: custom.example/v1\nkind: EncryptionConfiguration\nresources:\n- resources: [secrets]\n  providers: [{{identity: {{}}}}]"
    ));
    assert_eq!(code, 3, "{doc}");
    assert_eq!(doc["findings"].as_array().unwrap().len(), 1);
    assert_eq!(doc["findings"][0]["line"], 6);
}

#[test]
fn identity_before_multiple_key_providers_still_writes_plaintext() {
    let (code, doc) = scan(
        "- resources: [secrets]
  providers:
  - identity: {}
  - aesgcm: {keys: [{name: one, secret: DO_NOT_PRINT}]}
  - aescbc: {keys: [{name: two, secret: DO_NOT_PRINT}]}
  - secretbox: {keys: [{name: three, secret: DO_NOT_PRINT}]}",
    );
    assert_eq!(code, 3, "{doc}");
    assert_eq!(doc["findings"].as_array().unwrap().len(), 1);
    assert_eq!(doc["findings"][0]["line"], 6);
    assert_eq!(doc["unchecked"].as_array().unwrap().len(), 0);
}

#[test]
fn unknown_provider_reports_the_problem_line_even_after_a_known_writer() {
    let (code, doc) = scan(
        "- resources: [secrets]
  providers:
  - identity: {}
  - unknown: {name: DO_NOT_PRINT}",
    );
    assert_eq!(code, 2, "{doc}");
    assert_eq!(doc["unchecked"].as_array().unwrap().len(), 1);
    assert_eq!(doc["unchecked"][0]["line"], 7);
    assert_eq!(doc["findings"].as_array().unwrap().len(), 0);
}

#[test]
fn an_unrelated_entry_before_secrets_does_not_hide_the_writer() {
    let (code, doc) = scan(&format!(
        "- resources: [events]
  providers: [{{{KMS}}}]
- resources: [secrets]
  providers: [{{identity: {{}}}}]"
    ));
    assert_eq!(code, 3, "{doc}");
    assert_eq!(doc["findings"].as_array().unwrap().len(), 1);
    assert_eq!(doc["findings"][0]["line"], 7);
}

#[test]
fn repeating_secrets_in_separate_entries_appends_readers() {
    for (first, second, expected) in [("identity: {}", KMS, 3), (KMS, "identity: {}", 0)] {
        let (code, doc) = scan(&format!(
            "- resources: [secrets]
  providers: [{{{first}}}]
- resources: [secrets.]
  providers: [{{{second}}}]"
        ));
        assert_eq!(code, expected, "{doc}");
        assert_eq!(doc["unchecked"].as_array().unwrap().len(), 0);
        assert_eq!(
            doc["findings"].as_array().unwrap().len(),
            usize::from(expected == 3)
        );
        if expected == 3 {
            assert_eq!(doc["findings"][0]["line"], 5);
        }
    }
}

#[test]
fn empty_rules_masked_resources_and_broken_readers_stay_unchecked() {
    for rules in [
        "  []",
        "- resources: ['*.']\n  providers: [{identity: {}}]\n- resources: ['*.']\n  providers: [{identity: {}}]",
        "- resources: [secrets]\n  providers: [{identity: {}}]\n- resources: ['*.']\n  providers: []",
        "- resources: [secrets]\n  providers: [{identity: {}}]\n- resources: [secrets]\n  providers: [{}]",
        "- resources: ['*.apps']\n  providers: [{identity: {}}]\n- resources: [secrets, jobs.apps]\n  providers: [{identity: {}}]",
        "- resources: ['*.*']\n  providers: [{identity: {}}]\n- resources: [events]\n  providers: [{identity: {}}]",
    ] {
        let (code, doc) = scan(rules);
        assert_eq!(code, 2, "{rules}: {doc}");
        assert_eq!(doc["files_scanned"], 1);
        assert_eq!(doc["unchecked"].as_array().unwrap().len(), 1);
        assert!(doc["findings"].as_array().unwrap().is_empty());
    }
}

#[test]
fn legacy_encryption_config_is_recognized_only_in_the_core_v1_api() {
    for (api, kind, supported) in [
        ("v1", "EncryptionConfig", true),
        ("custom.example/v1", "EncryptionConfig", false),
        ("v1", "EncryptionConfiguration", false),
        ("apiserver.config.k8s.io/v1", "EncryptionConfig", false),
    ] {
        let (code, doc) = scan_config(&format!(
            "apiVersion: {api}\nkind: {kind}\nresources:\n- resources: [secrets]\n  providers: [{{identity: {{}}}}]\n"
        ));
        assert_eq!(code, if supported { 3 } else { 2 }, "{doc}");
        assert_eq!(doc["files_scanned"], usize::from(supported));
        assert_eq!(
            doc["findings"].as_array().unwrap().len(),
            usize::from(supported)
        );
        assert_eq!(doc["unchecked"].as_array().unwrap().len(), 0);
    }
}

#[test]
fn templated_keys_for_configmaps_do_not_hide_the_secret_writer() {
    let secrets = "- resources: [secrets]\n  providers: [{identity: {}}]";
    for key in ["#@ data.values.key", "{{ .Values.key }}"] {
        let configmaps = format!(
            "- resources: [configmaps]
  providers:
  - aescbc:
      keys:
      - name: key1
        secret: {key}"
        );
        for (rules, line) in [
            (format!("{secrets}\n{configmaps}"), 5),
            (format!("{configmaps}\n{secrets}"), 11),
        ] {
            let (code, doc) = scan(&rules);
            assert_eq!(code, 3, "{doc}");
            assert!(doc["unchecked"].as_array().unwrap().is_empty());
            let findings = doc["findings"].as_array().unwrap();
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0]["rule"], "unencrypted-secrets");
            assert_eq!(findings[0]["severity"], "high");
            assert_eq!(findings[0]["line"], line);
        }
    }
}
