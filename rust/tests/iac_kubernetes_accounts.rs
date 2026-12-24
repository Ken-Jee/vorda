//! A binding can target an account used by unrelated pods. An account can separately
//! request automatic credentials, which individual pods may opt out of.
use serde_json::{json, Value};
use std::process::Command;

fn scan(items: &[Value]) -> (i32, Value) {
    let list = json!({"apiVersion":"v1", "kind":"List", "items":items});
    scan_file(
        "accounts.json",
        &serde_json::to_string_pretty(&list).unwrap(),
    )
}

fn scan_file(file: &str, text: &str) -> (i32, Value) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(file), text).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .current_dir(dir.path())
        .args(["--state", "state", "iac", file, "--json"])
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

fn binding(kind: &str, subjects: Value) -> Value {
    json!({"apiVersion":"rbac.authorization.k8s.io/v1", "kind":kind,
        "metadata":{"name":"read","namespace":"team"},
        "roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"reader"},
        "subjects":subjects})
}

#[test]
fn only_default_accounts_are_reported_in_mixed_bindings() {
    let subjects = json!([
        {"kind":"User","name":"default"},
        {"kind":"ServiceAccount","name":"default-reader"},
        {"kind":"Group","name":"default"},
        {"kind":"ServiceAccount","name":"default","namespace":"other","apiGroup":""}
    ]);
    let mut custom = binding("RoleBinding", subjects.clone());
    custom["apiVersion"] = json!("other.example/v1");
    let (code, doc) = scan(&[
        binding("RoleBinding", subjects),
        binding(
            "ClusterRoleBinding",
            json!([{"kind":"ServiceAccount","name":"default","namespace":"ops"}]),
        ),
        binding(
            "RoleBinding",
            json!([{"kind":"ServiceAccount","name":"default"}]),
        ),
        custom,
    ]);
    assert_eq!(code, 3, "{doc}");
    let rows = doc["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 3, "{doc}");
    assert_eq!(doc["unchecked"], json!([]));
    for r in rows {
        assert_eq!(r["rule"], "default-account-binding");
        assert_eq!(r["severity"], "medium");
        assert_eq!(r["subject"], "default");
        assert!(r["message"].as_str().unwrap().contains("dedicated"));
    }
}

#[test]
fn templated_account_names_alone_do_not_make_bindings_unchecked() {
    for name in [
        "${SERVICE_ACCOUNT}",
        "$ACCOUNT",
        "@ACCOUNT@",
        "{{ account }}",
        "tiller-${NAMESPACE}",
        "${MY_APP}-provisioner",
        "YOUR_TEKTON_SERVICE_ACCOUNT",
    ] {
        let (code, doc) = scan(&[binding(
            "RoleBinding",
            json!([{"kind":"ServiceAccount","name":name}]),
        )]);
        assert_eq!(code, 0, "{name}: {doc}");
        assert_eq!(doc["findings"], json!([]));
        assert_eq!(doc["unchecked"], json!([]));
    }
    let (code, doc) = scan_file(
        "binding.yaml",
        r#"apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: read}
roleRef: {kind: ClusterRole, name: reader}
subjects:
- kind: ServiceAccount
  name: {{ .Values.serviceAccount.name }}
  namespace: team
"#,
    );
    assert_eq!(code, 0, "{doc}");
    assert_eq!(doc["files_scanned"], 1);
    assert_eq!(doc["findings"], json!([]));
    assert_eq!(doc["unchecked"], json!([]));
}

#[test]
fn default_account_is_certain_with_a_templated_namespace_or_role_name() {
    for (kind, namespace, role) in [
        (
            "ClusterRoleBinding",
            r#""{{ .Release.Namespace }}""#,
            "reader",
        ),
        ("ClusterRoleBinding", "{{ .Release.Namespace }}", "reader"),
        ("ClusterRoleBinding", "${NAMESPACE}", "reader"),
        ("RoleBinding", "<team>", "reader"),
        ("RoleBinding", "''", "reader"),
        ("RoleBinding", "", "reader"),
        ("RoleBinding", "team", "reader-{{ .Release.Namespace }}"),
        ("RoleBinding", "team", "${role}"),
        ("RoleBinding", "team", "{{ .Values.role }}"),
    ] {
        let yaml = format!(
            "apiVersion: rbac.authorization.k8s.io/v1
kind: {kind}
metadata: {{name: read}}
roleRef:
  kind: ClusterRole
  name: {role}
subjects:
- kind: ServiceAccount
  name: default
  namespace: {namespace}
"
        );
        let (code, doc) = scan_file("binding.yaml", &yaml);
        assert_eq!(code, 3, "{yaml}\n{doc}");
        assert_eq!(doc["unchecked"], json!([]));
        assert_eq!(doc["findings"].as_array().unwrap().len(), 1);
        let row = &doc["findings"][0];
        assert_eq!(row["rule"], "default-account-binding");
        assert_eq!(row["subject"], "default");
        assert_eq!(row["line"], 9);
    }
}

#[test]
fn ytt_binding_expressions_are_distinct_from_empty_fields() {
    for (name, namespace, role, expected) in [
        ("#@ data.values.account", "ops", "reader", 0),
        ("default", "#@ data.values.namespace", "reader", 3),
        ("default", "ops", "#@ data.values.role", 3),
        ("# missing account", "ops", "reader", 2),
        ("default", "# missing namespace", "reader", 2),
        ("default", "# example #@ data.values.namespace", "reader", 2),
        ("default", "null #@ data.values.namespace", "reader", 2),
        ("default", "#@", "reader", 2),
        ("default", "ops", "# missing role", 2),
    ] {
        let yaml = format!(
            "apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {{name: read}}
roleRef:
  kind: ClusterRole
  name: {role}
subjects:
- kind: ServiceAccount
  name: {name}
  namespace: {namespace}
"
        );
        let (code, doc) = scan_file("binding.yaml", &yaml);
        assert_eq!(code, expected, "{yaml}\n{doc}");
        assert_eq!(doc["files_scanned"], 1);
        assert_eq!(
            doc["unchecked"].as_array().unwrap().len(),
            usize::from(expected == 2)
        );
        assert_eq!(
            doc["findings"].as_array().unwrap().len(),
            usize::from(expected == 3)
        );
        if expected == 3 {
            let row = &doc["findings"][0];
            assert_eq!(row["rule"], "default-account-binding");
            assert_eq!(row["line"], 9);
        }
    }
}

#[test]
fn unknown_or_invalid_service_account_subjects_stay_unchecked() {
    for subject in [
        json!({"kind":"ServiceAccount"}),
        json!({"kind":"ServiceAccount","name":null}),
        json!({"kind":"ServiceAccount","name":["default"]}),
        json!({"kind":"ServiceAccount","name":{}}),
        json!({"kind":"ServiceAccount","name":""}),
        json!({"kind":"ServiceAccount","name":"default","namespace":{}}),
        json!({"kind":"ServiceAccount","name":"default","namespace":[]}),
        json!({"kind":"ServiceAccount","name":"default","apiGroup":"rbac.authorization.k8s.io"}),
        json!({"kind":"ServiceAccount","name":"default","apiGroup":{}}),
        json!({"kind":"$(KIND)","name":"default"}),
        json!({"kind":null,"name":"default"}),
        json!({"name":"default"}),
    ] {
        let (code, doc) = scan(&[binding("RoleBinding", json!([subject]))]);
        assert_eq!(code, 2, "{subject}: {doc}");
        assert_eq!(doc["findings"], json!([]));
        assert_eq!(doc["unchecked"].as_array().unwrap().len(), 1);
    }
    for subject in [
        json!({"kind":"ServiceAccount","name":"default"}),
        json!({"kind":"ServiceAccount","name":"default","namespace":""}),
        json!({"kind":"ServiceAccount","name":"default","namespace":null}),
    ] {
        let (code, doc) = scan(&[binding("ClusterRoleBinding", json!([subject]))]);
        assert_eq!(code, 2, "{doc}");
        assert_eq!(doc["findings"], json!([]));
        assert_eq!(doc["unchecked"].as_array().unwrap().len(), 1);
    }
}

#[test]
fn account_automount_is_an_explicit_default_that_pods_can_override() {
    let mut account = json!({"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"jobs"}});
    let mut items = vec![account.clone()];
    for value in [json!(null), json!(false), json!(true)] {
        account["automountServiceAccountToken"] = value;
        items.push(account.clone());
    }
    account["apiVersion"] = json!("other.example/v1");
    items.push(account);
    let (code, doc) = scan(&items);
    assert_eq!(code, 3, "{doc}");
    assert_eq!(doc["findings"].as_array().unwrap().len(), 1);
    let row = &doc["findings"][0];
    assert_eq!(row["object"], "ServiceAccount/jobs");
    assert_eq!(row["rule"], "service-account-token");
    assert_eq!(row["severity"], "low");
    assert_eq!(row["setting"], "automountServiceAccountToken");
    assert!(row["message"].as_str().unwrap().contains("override"));
    assert_eq!(doc["unchecked"], json!([]));
}

#[test]
fn dynamic_account_token_settings_are_unchecked() {
    for v in [
        json!("{{ value }}"),
        json!([]),
        json!({}),
        json!(2),
        json!("unknown"),
        json!(""),
    ] {
        let (code, doc) = scan(&[
            json!({"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"jobs"},
            "automountServiceAccountToken":v}),
        ]);
        assert_eq!(code, 2, "{doc}");
        assert_eq!(doc["findings"], json!([]));
        assert_eq!(doc["unchecked"].as_array().unwrap().len(), 1);
    }
}

#[test]
fn account_findings_and_unreadable_values_point_to_the_decisive_lines() {
    let mut rb = binding(
        "RoleBinding",
        json!([
            {"kind":"ServiceAccount", "name":"jobs.worker", "namespace":"${team}"},
            {"kind":"ServiceAccount", "name":"${account}"},
            {"kind":"ServiceAccount", "name":null},
            {"kind":"ServiceAccount", "name":"default"}
        ]),
    );
    rb["roleRef"] = json!({"kind":"Role", "name":"read"});
    let account = json!({"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"jobs"},
        "automountServiceAccountToken":true});
    let items = [rb, account];
    let (code, doc) = scan(&items);
    assert_eq!(code, 3, "{doc}");
    let input =
        serde_json::to_string_pretty(&json!({"apiVersion":"v1","kind":"List","items":items}))
            .unwrap();
    let line = |needle: &str| input.lines().position(|l| l.contains(needle)).unwrap() + 1;
    let rows = doc["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{doc}");
    for (rule, key) in [
        ("service-account-token", "automountServiceAccountToken"),
        ("default-account-binding", r#""name": "default""#),
    ] {
        let row = rows.iter().find(|r| r["rule"] == rule).unwrap();
        assert_eq!(row["line"], line(key), "{row}");
    }
    assert_eq!(doc["unchecked"].as_array().unwrap().len(), 1, "{doc}");
    assert_eq!(doc["unchecked"][0]["line"], line(r#""name": null"#));
}

#[test]
fn legacy_bindings_and_privileged_bindings_keep_both_rules() {
    for kind in ["RoleBinding", "ClusterRoleBinding"] {
        let mut rb = binding(
            kind,
            json!([{"kind":"ServiceAccount","name":"default","namespace":"ops"}]),
        );
        rb["roleRef"]["name"] = json!("cluster-admin");
        rb["apiVersion"] = json!("rbac.authorization.k8s.io/v1beta1");
        let (code, doc) = scan(&[rb]);
        assert_eq!(code, 3, "{doc}");
        let rows = doc["findings"].as_array().unwrap();
        assert_eq!(rows.len(), 2, "{doc}");
        for rule in ["privileged-binding", "default-account-binding"] {
            assert!(rows.iter().any(|r| r["rule"] == rule), "{doc}");
        }
        assert_eq!(doc["unchecked"], json!([]));
    }
}

#[test]
fn an_ambiguous_role_cannot_establish_a_default_account_grant() {
    for role in [
        Value::Null,
        json!({"kind":"Role","name":"read"}),
        json!({"kind":"ClusterRole","name":null}),
        json!({"kind":"ClusterRole","name":{}}),
        json!({"kind":"ClusterRole","name":[]}),
        json!({"kind":"ClusterRole","name":""}),
        json!({"kind":"ClusterRole","name":"read","apiGroup":"other.example"}),
    ] {
        let mut rb = binding(
            "ClusterRoleBinding",
            json!([{"kind":"ServiceAccount","name":"default","namespace":"ops"}]),
        );
        rb["roleRef"] = role;
        let (code, doc) = scan(&[rb]);
        assert_eq!(code, 2, "{doc}");
        assert_eq!(doc["findings"], json!([]));
        assert_eq!(doc["unchecked"].as_array().unwrap().len(), 1);
    }
}

#[test]
fn empty_subject_lists_and_unreadable_subject_lists_are_distinct() {
    let mut missing = binding("RoleBinding", Value::Null);
    missing.as_object_mut().unwrap().remove("subjects");
    let (code, doc) = scan(&[
        missing,
        binding("RoleBinding", Value::Null),
        binding("RoleBinding", json!([])),
    ]);
    assert_eq!(code, 0, "{doc}");
    assert_eq!(doc["unchecked"], json!([]));
    let (code, doc) = scan(&[binding("RoleBinding", json!("{{ subjects }}"))]);
    assert_eq!(code, 2, "{doc}");
    assert_eq!(doc["unchecked"].as_array().unwrap().len(), 1);
}
