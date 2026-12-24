//! Tiller identity comes from the object and its selected pods, never a name or port alone.
use serde_json::{json, Value};
use std::process::Command;

fn scan(manifest: &str, format: &str) -> (i32, Value) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("helm.yaml"), manifest).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .current_dir(dir.path())
        .args(["--state", "state", "iac", "helm.yaml", format])
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

const SERVICE: &str = "apiVersion: v1
kind: Service
metadata:
  name: tiller-deploy
  labels: {app: helm, name: tiller}
spec:
  type: ClusterIP
  selector:
    app: helm
    name: tiller
  ports: [{port: 44134, targetPort: tiller}]
";

#[test]
fn service_is_one_finding_from_its_identity_through_its_selector() {
    let (code, doc) = scan(SERVICE, "--json");
    assert_eq!(code, 3, "{doc}");
    assert_eq!(doc["findings"].as_array().unwrap().len(), 1);
    let row = &doc["findings"][0];
    assert_eq!(row["rule"], "helm-tiller");
    assert_eq!(row["object"], "Service/tiller-deploy");
    assert_eq!(row["severity"], "high");
    assert_eq!(row["line"], 4);
    assert_eq!(row["end_line"], 10);
    assert!(row["message"].as_str().unwrap().contains("Tiller"));
    assert_eq!(doc["unchecked"], json!([]));

    let (_, sarif) = scan(SERVICE, "--sarif");
    let run = &sarif["runs"][0];
    assert!(run["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["id"] == "helm-tiller"));
    assert_eq!(run["results"][0]["ruleId"], "helm-tiller");
}

#[test]
fn name_port_labels_or_selector_alone_do_not_identify_tiller() {
    for manifest in [
        SERVICE.replace("app: helm\n", "app: billing\n"),
        SERVICE.replace("name: tiller\n", "name: tiller-metrics\n"),
        SERVICE.replace("app: helm\n", "app: Helm\n"),
        SERVICE.replace("name: tiller\n", "other: tiller\n"),
        SERVICE.replace("app: helm\n", "app.kubernetes.io/name: helm\n"),
        SERVICE.replace("    app: helm\n    name: tiller\n", "    {}\n"),
        SERVICE.replace("  selector:", "  unrelated:"),
        SERVICE.replace("ClusterIP", "ExternalName"),
        SERVICE.replace("apiVersion: v1", "apiVersion: serving.knative.dev/v1"),
        SERVICE
            .replace("tiller-deploy", "other")
            .replace("labels:", "annotations:"),
    ] {
        let (_, doc) = scan(&manifest, "--json");
        assert!(
            doc["findings"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["rule"] != "helm-tiller"),
            "{manifest}: {doc}"
        );
    }
}

#[test]
fn renamed_deployments_and_services_can_use_the_installer_labels() {
    let labels = json!({"name":"tiller","app":"helm","team":"dev"});
    let mut items = vec![
        json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"old","labels":labels},
        "spec":{"selector":labels,"ports":[{"port":8443}]}}),
    ];
    for api in [
        "apps/v1",
        "apps/v1beta1",
        "apps/v1beta2",
        "extensions/v1beta1",
        "other.example/v1",
    ] {
        items.push(json!({"apiVersion":api,"kind":"Deployment","metadata":{"name":"server","labels":labels},
            "spec":{"selector":{"matchLabels":labels},"template":{"metadata":{"labels":labels},
            "spec":{"containers":[{"name":"tiller","image":"example.invalid/server:2"}]}}}}));
    }
    let mut unrelated = items[1].clone();
    unrelated["spec"]["template"]["metadata"]["labels"]["name"] = json!("other");
    items.push(unrelated);
    let (_, doc) = scan(
        &json!({"apiVersion":"v1","kind":"List","items":items}).to_string(),
        "--json",
    );
    let rows: Vec<_> = doc["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["rule"] == "helm-tiller")
        .collect();
    assert_eq!(rows.len(), 5, "{rows:?}");
    assert_eq!(
        rows.iter().filter(|r| r["object"] == "Service/old").count(),
        1
    );
}

#[test]
fn unreadable_tiller_selectors_are_unchecked() {
    for selector in [
        "[]",
        "'${LABELS}'",
        "{app: helm, name: ['tiller']}",
        "{app: helm, name: '{{ .Name }}'}",
        "{app: {value: helm}, name: tiller}",
        "{app: '$(APP)', name: tiller}",
        "{app: helm, name: '${NAME}'}",
        "{app: null, name: tiller}",
        "{app: helm, name: null}",
        "{app: helm, '${KEY}': tiller}",
    ] {
        let manifest =
            SERVICE.replace("\n    app: helm\n    name: tiller", &format!(" {selector}"));
        let (code, doc) = scan(&manifest, "--json");
        assert_eq!(code, 2, "{manifest}: {doc}");
        assert_eq!(doc["findings"], json!([]));
        assert_eq!(doc["unchecked"][0]["object"], "Service/tiller-deploy");
    }
}

#[test]
fn templated_app_without_name_is_not_tiller() {
    assert_not_tiller("app: ${APP}");
}

#[test]
fn templated_name_without_app_is_not_tiller() {
    assert_not_tiller("name: ${NAME}");
}

#[test]
fn templated_chart_labels_without_name_are_not_tiller() {
    assert_not_tiller(
        r#"app: '{{ template "name" . }}'
    chart: '{{ .Chart.Name }}-{{ .Chart.Version }}'
    release: '{{ .Release.Name }}'
    heritage: '{{ .Release.Service }}'"#,
    );
}

fn assert_not_tiller(labels: &str) {
    let manifest = format!(
        "apiVersion: v1
kind: Service
metadata:
  name: web
  labels:
    {labels}
spec:
  selector: {{app: web}}
  ports: [{{port: 80}}]
"
    );
    let (code, doc) = scan(&manifest, "--json");
    assert_eq!(code, 0, "{manifest}: {doc}");
    assert_eq!(doc["unchecked"], json!([]));
}

#[test]
fn unrelated_service_labels_leave_ordinary_services_clean() {
    for labels in [
        "app: vitess\n    cell: {{cell}}",
        "team:",
        "release: ${RELEASE}\n    app: web",
        "name: ${NAME}\n    app: web",
        "app: ${APP}\n    name: web",
        "'${KEY}': tiller\n    app: web",
    ] {
        assert_not_tiller(labels);
    }
}

#[test]
fn unrelated_deployment_labels_do_not_make_tiller_unchecked() {
    let manifest = "apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  labels:
    app: web
    version: ${VERSION}
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers: [{name: web, image: example.invalid/web:1}]
";
    let (_, doc) = scan(manifest, "--json");
    assert_eq!(doc["unchecked"], json!([]), "{doc}");
}

#[test]
fn extra_labels_do_not_hide_a_complete_tiller_selector() {
    for selector in [
        "{app: helm, name: tiller, team: []}",
        "{app: helm, name: tiller, '${KEY}': x}",
    ] {
        let manifest =
            SERVICE.replace("\n    app: helm\n    name: tiller", &format!(" {selector}"));
        let (code, doc) = scan(&manifest, "--json");
        assert_eq!(code, 3, "{doc}");
        assert_eq!(doc["findings"][0]["rule"], "helm-tiller");
        assert_eq!(doc["unchecked"], json!([]));
    }
}

#[test]
fn aliased_and_reordered_selectors_use_the_fields_on_the_service() {
    let manifest = "apiVersion: v1
kind: Service
spec:
  selector: &pods {name: tiller, app: helm}
  ports: [{port: 1000}]
metadata:
  name: old
  labels: *pods
";
    let (_, result) = scan(manifest, "--json");
    let row = &result["findings"][0];
    assert_eq!(row["rule"], "helm-tiller");
    assert_eq!(row["line"], 4);
    assert_eq!(row["end_line"], 8);
}

#[test]
fn absent_labels_and_selector_are_valid_for_ordinary_services() {
    let manifest = "apiVersion: v1
kind: Service
metadata: {name: web, labels: null}
spec: {selector: null, ports: [{port: 443}]}
";
    let (code, result) = scan(manifest, "--json");
    assert_eq!(code, 0, "{result}");
    assert_eq!(result["unchecked"], json!([]));
}
