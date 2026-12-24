//! Exercise direct API server commands and the pod settings declared in Knative v1 resources.
use serde_json::{json, Value};
use std::process::Command;

fn scan(manifest: &str, format: &str) -> (i32, Value) {
    let dir = tempfile::tempdir().unwrap();
    let manifest = manifest.replace("@pinned", &format!("@sha256:{}", "a".repeat(64)));
    std::fs::write(dir.path().join("manifest.yaml"), manifest).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .current_dir(dir.path())
        .args(["--state", "state", "iac", "manifest.yaml", format])
        .output()
        .unwrap();
    let result = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&output.stderr)));
    (output.status.code().unwrap(), result)
}

fn pod(command: Value, args: Value) -> String {
    json!({
        "apiVersion": "v1", "kind": "Pod", "metadata": {"name": "control"},
        "spec": {"containers": [{"name":"api", "image":"server:1@pinned", "command": command, "args": args}]}
    }).to_string()
}

#[test]
fn empty_api_server_positionals_are_allowed_but_flag_values_stay_attached() {
    for (command, args, expected) in [
        (
            json!(["kube-apiserver"]),
            json!([""]),
            Some("audit-policy-file"),
        ),
        (
            json!(["/bin/kube-apiserver", ""]),
            json!(["", "--audit-policy-file=p"]),
            Some("audit-log-path"),
        ),
        (
            json!(["kube-apiserver", "--audit-policy-file", ""]),
            json!(["--audit-log-path=-"]),
            Some("audit-policy-file"),
        ),
        (
            json!(["kube-apiserver", "--audit-policy-file=p"]),
            json!(["", "--audit-webhook-config-file=w", ""]),
            None,
        ),
        (
            json!(["kube-apiserver"]),
            json!([
                "--audit-log-path",
                "-",
                "--audit-policy-file",
                "p",
                "--",
                ""
            ]),
            None,
        ),
    ] {
        let input = pod(command, args);
        let (_, doc) = scan(&input, "--json");
        assert_eq!(doc["unchecked"], json!([]), "{input}");
        let audits: Vec<_> = doc["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|x| x["rule"] == "apiserver-audit")
            .map(|x| x["setting"].as_str().unwrap())
            .collect();
        assert_eq!(audits, expected.into_iter().collect::<Vec<_>>(), "{input}");
        let (_, sarif) = scan(&input, "--sarif");
        assert_eq!(
            sarif["runs"][0]["invocations"][0]["executionSuccessful"],
            true
        );
    }
}

#[test]
fn unknown_or_nonempty_arguments_stay_unchecked() {
    for (component, args) in [
        ("kube-apiserver", json!(["", " "])),
        ("kube-apiserver", json!(["other"])),
        ("kube-apiserver", json!(["--", "", "--audit-policy-file=p"])),
        ("kube-apiserver", json!(["$(FLAGS)"])),
        ("kube-apiserver", json!([null])),
        ("kube-apiserver", json!(["{{ flags }}"])),
        ("kube-apiserver", json!(["--audit-log-path=${LOG}"])),
        ("kube-apiserver", json!(["--audit-log-path", null])),
        ("kube-apiserver", json!([[""]])),
        ("kubelet", json!([""])),
        ("etcd", json!([""])),
    ] {
        let (_, doc) = scan(&pod(json!([component]), args), "--json");
        assert_eq!(doc["unchecked"].as_array().unwrap().len(), 1, "{doc}");
        assert!(doc["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|x| x["rule"] != "apiserver-audit"));
    }
}

#[test]
fn knative_workloads_reuse_checks_at_the_declared_settings() {
    for (group, kind) in [
        ("serving", "Service"),
        ("serving", "Configuration"),
        ("serving", "Revision"),
        ("sources", "ContainerSource"),
    ] {
        let mut spec = json!({
            "hostNetwork":true, "hostIPC":true, "hostPID":true, "automountServiceAccountToken":true,
            "volumes":[{"name":"disk","hostPath":{"path":"/etc"}}],
            "initContainers":[{"image":"setup:1@pinned","name":"setup","securityContext":{"privileged":true}}],
            "containers":[{"image":"server:1@pinned","name":"api","command":["kube-apiserver"], "args":[""]}]
        });
        if kind != "Revision" {
            spec = json!({"template":{"spec":spec}});
        }
        let input = json!({"apiVersion":format!("{group}.knative.dev/v1"), "kind":kind,
            "metadata":{"name":"sample"}, "spec":spec});
        let (code, doc) = scan(&input.to_string(), "--json");
        assert_eq!(code, 3, "{kind}: {doc}");
        assert_eq!(doc["unchecked"], json!([]));
        let mut rules: Vec<_> = doc["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| {
                assert_eq!(x["object"], format!("{kind}/sample"));
                x["rule"].as_str().unwrap()
            })
            .collect();
        rules.sort();
        assert_eq!(
            rules,
            [
                "apiserver-audit",
                "host-namespaces",
                "host-namespaces",
                "host-namespaces",
                "host-path",
                "privileged",
                "service-account-token"
            ],
            "{kind}"
        );
    }
}

#[test]
fn use_template_overrides_and_leave_controller_defaults_alone() {
    let input = r#"apiVersion: v1
kind: List
items:
- apiVersion: serving.knative.dev/v1
  kind: Service
  metadata: {name: web}
  spec:
    template:
      spec:
        securityContext: {runAsUser: 0}
        containers:
        - image: web:1@pinned
          securityContext: {runAsUser: 12000}
---
apiVersion: serving.knative.dev/v1
kind: Revision
metadata: {name: worker}
spec:
  containers:
  - image: worker:2@pinned
    securityContext: {allowPrivilegeEscalation: true}
"#;
    let (code, doc) = scan(input, "--json");
    assert_eq!(code, 3);
    assert_eq!(doc["unchecked"], json!([]));
    assert_eq!(doc["findings"].as_array().unwrap().len(), 1, "{doc}");
    assert_eq!(doc["findings"][0]["rule"], "privilege-escalation");
    assert_eq!(doc["findings"][0]["line"], 21);
    assert_eq!(doc["findings"][0]["container"], "containers[0]");
}

#[test]
fn invalid_or_dynamic_templates_do_not_pass_as_clean() {
    let invalid_specs = [
        "{}",
        "containers: []",
        "containers: [null]",
        "containers: '{{ pods }}'",
        "containers: [{image: 'web:1@pinned'}]\nhostNetwork: '{{ enabled }}'",
        "containers: [{image: 'web:1@pinned'}]\ninitContainers: invalid",
        "containers: [{image: 'web:1@pinned', securityContext: {privileged: unknown}}]",
        "containers: [{image: 'web:1@pinned'}]\nsecurityContext: {runAsUser: '${uid}'}",
        "containers: [{image: 'web:1@pinned'}]\nvolumes: [{name: dir, hostPath: {path: '{{ path }}'}}]",
        "containers: [{image: 'web:1@pinned', securityContext: {capabilities: {add: ['{{ cap }}']}}}]",
        "containers: [{image: 'web:1@pinned', command: malformed}]",
        "containers: [{image: 'web:1@pinned', ports: [{hostPort: '{{ port }}'}]}]",
        "containers: [{image: 'web:1@pinned', securityContext: {procMount: '${mode}'}}]",
        "containers: [{image: 'web:1@pinned'}]\nsecurityContext: {sysctls: [{name: '${key}'}]}",
        "containers: [{image: 'web:1@pinned', volumeMounts: [invalid]}]",
        "containers: [{image: '${image}'}]",
        "containers: [{image: 'web:1@pinned', command: [kube-apiserver], args: ['$(FLAGS)']}]",
    ];
    for spec in invalid_specs {
        let spec = spec.replace('\n', "\n  ");
        let input = format!(
            "apiVersion: serving.knative.dev/v1\nkind: Revision\nmetadata: {{name: test}}\nspec:\n  {spec}\n"
        );
        let (code, doc) = scan(&input, "--json");
        assert_eq!(code, 2, "{input}: {doc}");
        assert!(!doc["unchecked"].as_array().unwrap().is_empty());
    }
}

#[test]
fn unrelated_services_and_custom_kinds_are_not_knative_workloads() {
    for (api, kind) in [
        ("v1", "Service"),
        ("other.example/v1", "Revision"),
        ("serving.knative.dev/v1", "ContainerSource"),
        ("sources.knative.dev/v1", "Configuration"),
    ] {
        let input = format!(
            "apiVersion: {api}\nkind: {kind}\nspec:\n  template:\n    spec: {{hostPID: true, containers: [{{image: 'web:1@pinned'}}]}}\n"
        );
        assert_eq!(scan(&input, "--json").1["findings"], json!([]));
    }
}

#[test]
fn only_known_versions_use_the_v1_template_shape() {
    let service = r#"apiVersion: serving.knative.dev/v1
kind: Service
metadata: {name: hello}
spec:
  template:
    spec:
      containers:
      - image: app:1@pinned
"#;
    let (code, doc) = scan(service, "--json");
    assert_eq!(code, 0, "{doc}");
    assert_eq!(doc["files_scanned"], 1);
    assert_eq!(doc["unchecked"], json!([]));
    let (code, doc) = scan(&service.replace("dev/v1", "dev/v1alpha1"), "--json");
    assert_eq!(code, 2);
    assert_eq!(doc["unchecked"][0]["object"], "Service/hello");
}
