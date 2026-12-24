//! `vorda iac --sarif` regions carry each finding's span from `--json`: a finding about a
//! missing setting covers its whole container, rule or instruction, so code scanning and other
//! SARIF readers see the same lines as `--json`.

mod secrets_support;
use secrets_support::write;
use serde_json::Value;
use std::{path::Path, process::Command};

fn run(cwd: &Path, format: &str) -> Value {
    let state = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .current_dir(cwd)
        .arg("--state")
        .arg(state.path().join("never-created"))
        .args(["iac", ".", format])
        .output()
        .unwrap();
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn sarif_regions_match_json_spans() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "pod.yaml",
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - name: app\n    image: nginx:1.27\n    securityContext:\n      privileged: true\n",
    );
    write(
        dir.path(),
        "role.yaml",
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: r\n  namespace: x\nrules:\n- apiGroups: [\"\"]\n  resources: [\"secrets\"]\n  verbs:\n  - get\n",
    );
    write(
        dir.path(),
        "Dockerfile",
        "FROM alpine:3.20\nRUN curl -fsSL https://example.com/i.sh \\\n  | sh\n",
    );
    let json = run(dir.path(), "--json");
    let sarif = run(dir.path(), "--sarif");
    let findings = json["findings"].as_array().unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(findings.len(), results.len(), "{sarif}");
    let mut spans = 0;
    for (finding, result) in findings.iter().zip(results) {
        let region = &result["locations"][0]["physicalLocation"]["region"];
        let (line, end) = (
            finding["line"].as_u64().unwrap(),
            finding["end_line"].as_u64().unwrap(),
        );
        assert_eq!(region["startLine"].as_u64(), Some(line), "{finding}");
        assert_eq!(
            region["endLine"].as_u64(),
            (end > line).then_some(end),
            "{finding}"
        );
        spans += usize::from(end > line);
    }
    // The container-wide, rule-wide and continued-RUN findings above span several lines.
    assert!(spans >= 3, "{json}");
    let rbac = results
        .iter()
        .find(|r| r["ruleId"] == "rbac-secrets")
        .expect("rbac-secrets finding");
    let region = &rbac["locations"][0]["physicalLocation"]["region"];
    assert_eq!(
        (region["startLine"].as_u64(), region["endLine"].as_u64()),
        (Some(7), Some(10))
    );
}

#[test]
fn kubernetes_results_have_catalogue_entries() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "network.yaml",
        "apiVersion: policy/v1beta1
kind: PodSecurityPolicy
metadata: {name: legacy}
spec:
  allowedProcMountTypes: [Unmasked]
---
apiVersion: v1
kind: Service
metadata:
  name: web
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-scheme: internet-facing
spec:
  type: LoadBalancer
  ports: [{port: 443}]
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: jobs}
automountServiceAccountToken: true
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: read}
subjects: [{kind: ServiceAccount, name: default}]
roleRef: {kind: Role, name: reader, apiGroup: rbac.authorization.k8s.io}
",
    );
    let sarif = run(dir.path(), "--sarif");
    let run = &sarif["runs"][0];
    let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    let results = run["results"].as_array().unwrap();
    for id in [
        "psp-proc-mount",
        "external-load-balancer",
        "default-account-binding",
        "service-account-token",
    ] {
        assert!(results.iter().any(|r| r["ruleId"] == id), "{id}");
        assert_eq!(rules.iter().filter(|r| r["id"] == id).count(), 1, "{id}");
    }
}

#[test]
fn unencrypted_secrets_has_one_catalogue_entry_and_no_key_material() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "encryption.yaml",
        "apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
- resources: [secrets]
  providers:
  - identity: {}
  - aescbc: {keys: [{name: one, secret: DO_NOT_PRINT}]}
",
    );
    let sarif = run(dir.path(), "--sarif");
    assert!(!sarif.to_string().contains("DO_NOT_PRINT"));
    assert_single_rule(&sarif, "unencrypted-secrets", 6);
}

fn assert_single_rule(sarif: &Value, id: &str, line: u64) {
    let run = &sarif["runs"][0];
    let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    let results = run["results"].as_array().unwrap();
    assert_eq!(rules.iter().filter(|r| r["id"] == id).count(), 1);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["ruleId"], id);
    assert_eq!(
        results[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
        line
    );
}

#[test]
fn kubelet_client_ca_advice_has_one_catalogue_entry_and_the_empty_path_line() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "kubelet.yaml",
        "apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
protectKernelDefaults: true
authentication:
  x509:
    clientCAFile: ''
",
    );
    let sarif = run(dir.path(), "--sarif");
    assert_single_rule(&sarif, "kubelet-client-ca", 6);
}
