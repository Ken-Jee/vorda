//! Only explicit load balancer settings identify the requested scope offline.
use serde_json::{json, Value};
use std::process::Command;

const SCHEME: &str = "service.beta.kubernetes.io/aws-load-balancer-scheme";
const AWS: &str = "service.beta.kubernetes.io/aws-load-balancer-internal";
const AZURE: &str = "service.beta.kubernetes.io/azure-load-balancer-internal";
const GKE: &str = "networking.gke.io/load-balancer-type";
const LEGACY: &str = "cloud.google.com/load-balancer-type";
const PUBLIC: &str = "networking.gke.io/l4-regional-external";
const PRIVATE: &str = "networking.gke.io/l4-regional-internal";
const EKS: &str = "eks.amazonaws.com/nlb";

fn service(annotations: Value, class: Option<&str>) -> Value {
    let mut service = json!({"apiVersion":"v1","kind":"Service",
        "metadata":{"name":"web","annotations":annotations},
        "spec":{"type":"LoadBalancer","ports":[{"port":443}],"selector":{"app":"web"}}});
    if let Some(c) = class {
        service["spec"]["loadBalancerClass"] = json!(c);
    }
    service
}

fn scan(value: &Value) -> (i32, Value) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("lb.json"),
        serde_json::to_string_pretty(value).unwrap(),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .current_dir(dir.path())
        .args(["--state", "state", "iac", "lb.json", "--json"])
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

#[test]
fn explicit_external_choices_are_reported_once_at_the_decisive_setting() {
    let mut null_class = service(json!({SCHEME:"internet-facing"}), None);
    null_class["spec"]["loadBalancerClass"] = Value::Null;
    for (svc, key) in [
        (null_class, SCHEME),
        (
            service(json!({SCHEME:"internet-facing",AWS:"true"}), None),
            SCHEME,
        ),
        (service(json!({AWS:"false"}), None), AWS),
        (service(json!({AZURE:"false"}), None), AZURE),
        (service(json!({GKE:"External"}), None), GKE),
        (service(json!({LEGACY:"External"}), None), LEGACY),
        (
            service(json!({GKE:"External",LEGACY:"External"}), None),
            GKE,
        ),
        (service(json!({}), Some(PUBLIC)), "loadBalancerClass"),
        (
            service(json!({SCHEME:"internet-facing"}), Some(EKS)),
            SCHEME,
        ),
        (
            service(json!({SCHEME:"internet-facing",AZURE:"false"}), None),
            SCHEME,
        ),
        (service(json!({AZURE:"false",GKE:"External"}), None), AZURE),
        (
            service(json!({AZURE:"true"}), Some(PUBLIC)),
            "loadBalancerClass",
        ),
        (
            service(
                json!({SCHEME:"internet-facing"}),
                Some("service.k8s.aws/nlb"),
            ),
            SCHEME,
        ),
    ] {
        let (code, doc) = scan(&svc);
        assert_eq!(code, 3, "{svc}: {doc}");
        assert_eq!(doc["findings"].as_array().unwrap().len(), 1);
        let row = &doc["findings"][0];
        assert_eq!(row["rule"], "external-load-balancer");
        assert_eq!(row["severity"], "medium");
        assert_eq!(row["setting"], key);
        assert!(row["message"].as_str().unwrap().contains("internal"));
        let text = serde_json::to_string_pretty(&svc).unwrap();
        let line = text.lines().position(|l| l.contains(key)).unwrap() + 1;
        assert_eq!(row["line"], line);
        assert_eq!(doc["unchecked"], json!([]));
    }
}

#[test]
fn internal_or_unspecified_scope_does_not_imply_public_access() {
    let mut unannotated = service(json!({}), None);
    unannotated["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("annotations");
    let mut unrelated = service(json!({SCHEME:"internet-facing"}), None);
    unrelated["apiVersion"] = json!("example.org/v1");
    let mut cluster_ip = service(json!({AZURE:"false"}), None);
    cluster_ip["spec"]["type"] = json!("ClusterIP");
    let mut implicit = service(json!({SCHEME:"internet-facing"}), None);
    implicit["spec"].as_object_mut().unwrap().remove("type");
    let mut null_class = service(json!({}), None);
    null_class["spec"]["loadBalancerClass"] = Value::Null;
    for svc in [
        null_class,
        service(Value::Null, None),
        implicit,
        unannotated,
        unrelated,
        cluster_ip,
        service(json!({}), None),
        service(json!({}), Some("service.k8s.aws/nlb")),
        service(json!({}), Some("custom.example/lb")),
        service(json!({SCHEME:"internal",AWS:"false"}), None),
        service(json!({SCHEME:"internal",AZURE:"true"}), None),
        service(json!({SCHEME:"internal"}), Some(EKS)),
        service(json!({AWS:"false"}), Some(EKS)),
        service(json!({AZURE:"false"}), Some(EKS)),
        service(json!({SCHEME:"internet-facing"}), Some(PRIVATE)),
        service(json!({AWS:"0.0.0.0/0"}), None),
        service(json!({AWS:"10.0.0.0/8"}), None),
        service(json!({AWS:"fd00::/8"}), None),
        service(json!({GKE:"internal"}), None),
        service(json!({LEGACY:"internal"}), None),
        service(json!({AWS:"true",AZURE:"true",GKE:"Internal"}), None),
        service(json!({AWS:"true"}), None),
        service(json!({AZURE:"true"}), None),
        service(json!({GKE:"Internal"}), None),
        service(json!({LEGACY:"Internal"}), None),
        service(json!({}), Some(PRIVATE)),
        service(json!({"example.net/load-balancer-type":"External"}), None),
        service(
            json!({"service.beta.kubernetes.io/aws-load-balancer-type":"external"}),
            None,
        ),
    ] {
        let (code, doc) = scan(&svc);
        assert_eq!(code, 0, "{svc}: {doc}");
        assert_eq!(doc["findings"], json!([]));
        assert_eq!(doc["unchecked"], json!([]));
    }
}

#[test]
fn mixed_or_opaque_scope_is_unchecked() {
    for svc in [
        service(json!({SCHEME:"public"}), None),
        service(json!({SCHEME:"public"}), Some(EKS)),
        service(json!({AWS:"0.0.0.0/33"}), None),
        service(json!({AWS:"fd00::/129"}), None),
        service(json!({AWS:"bogus/12"}), None),
        service(json!({AWS:"10.0.0.0/+1"}), None),
        service(json!({AWS:"0.0.0.0/0"}), Some("service.k8s.aws/nlb")),
        service(json!({AZURE:"0.0.0.0/0"}), None),
        service(json!({GKE:"external"}), None),
        service(json!({}), Some("${CONTROLLER}")),
        service(json!({AWS:"{{ internal }}"}), None),
        service(json!({GKE:"${scope}"}), None),
        service(json!({AZURE:[]}), None),
        service(json!({AZURE:null}), None),
        service(json!({GKE:"External",LEGACY:"Internal"}), None),
        service(json!({AZURE:"false",AWS:"true"}), None),
        service(json!({GKE:"Internal"}), Some(PUBLIC)),
        service(json!({SCHEME:"internet-facing"}), Some("custom.example/lb")),
        service(json!("{{ annotations }}"), None),
    ] {
        let (code, doc) = scan(&svc);
        assert_eq!(code, 2, "{svc}: {doc}");
        assert_eq!(doc["findings"], json!([]));
        assert_eq!(doc["unchecked"].as_array().unwrap().len(), 1);
    }
}

#[test]
fn unchecked_scope_points_at_the_conflicting_annotation() {
    let svc = service(json!({SCHEME:"internet-facing",AZURE:"true"}), None);
    let (code, doc) = scan(&svc);
    assert_eq!(code, 2, "{doc}");
    assert_eq!(doc["findings"], json!([]));
    let text = serde_json::to_string_pretty(&svc).unwrap();
    let line = text.lines().position(|l| l.contains(AZURE)).unwrap() + 1;
    assert_eq!(doc["unchecked"][0]["line"], line);
}
