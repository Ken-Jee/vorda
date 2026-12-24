//! `kubernetes_*` Terraform resources are rebuilt as the manifests they apply and checked by the
//! manifest rules. Each case pairs a resource with the YAML manifest it applies; both must give
//! the same rules, so a wrong field mapping shows up as a missing or extra finding.

use super::{assert_unchecked, scan, write};
use serde_json::{json, Value};

const DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

fn rules(result: &Value) -> Vec<String> {
    let mut rules: Vec<String> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["rule"].as_str().unwrap().to_owned())
        .collect();
    rules.sort();
    rules
}

/// Each finding's rule with its value fields, which name the setting, variable or path found.
fn details(result: &Value) -> Vec<String> {
    const VALUES: [&str; 16] = [
        "user",
        "variable",
        "source",
        "image",
        "port",
        "command",
        "setting",
        "host_path",
        "capability",
        "limit",
        "permission",
        "role",
        "subject",
        "address",
        "annotation",
        "sysctl",
    ];
    let mut rows: Vec<String> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            let values: Vec<String> = VALUES
                .iter()
                .filter_map(|key| row.get(*key).map(|value| format!("{key}={value}")))
                .collect();
            format!("{} {}", row["rule"].as_str().unwrap(), values.join(" "))
        })
        .collect();
    rows.sort();
    rows
}

fn scan_terraform(terraform: &str) -> Value {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", terraform);
    let (_, result) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(result["errors"], json!([]), "{terraform}\n{result}");
    result
}

fn scan_manifest(manifest: &str) -> Value {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "manifest.yaml", manifest);
    let (_, result) = scan(dir.path(), &["manifest.yaml"], "--json");
    assert_eq!(result["errors"], json!([]), "{manifest}\n{result}");
    assert_eq!(result["unchecked"], json!([]), "{manifest}\n{result}");
    result
}

/// The resource is fully checked and gives the same rules as its manifest.
fn same(terraform: &str, manifest: &str) -> Vec<String> {
    let checked = scan_terraform(terraform);
    assert_unchecked(&checked, &[]);
    let manifest = scan_manifest(manifest);
    assert_eq!(
        details(&checked),
        details(&manifest),
        "{terraform}\n{checked}"
    );
    let found = rules(&checked);
    for row in checked["findings"].as_array().unwrap() {
        assert_eq!(row["format"], "terraform", "{row}");
        assert!(
            row["object"].as_str().unwrap().starts_with("kubernetes_"),
            "{row}"
        );
    }
    found
}

#[test]
fn a_bare_pod_matches_its_manifest() {
    let found = same(
        r#"resource "kubernetes_pod" "web" {
  metadata {
    name = "web"
  }
  spec {
    container {
      name  = "web"
      image = "nginx:1.27"
    }
  }
}
"#,
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n  - name: web\n    image: nginx:1.27\n",
    );
    for rule in [
        "root-container",
        "seccomp",
        "service-account-token",
        "resource-limits",
    ] {
        assert!(found.iter().any(|r| r == rule), "{rule}: {found:?}");
    }
}

#[test]
fn a_hardened_pod_matches_its_manifest() {
    let found = same(
        &format!(
            r#"resource "kubernetes_pod_v1" "web" {{
  metadata {{
    name = "web"
  }}
  spec {{
    automount_service_account_token = false
    security_context {{
      run_as_non_root = true
      run_as_user     = 10001
      seccomp_profile {{
        type = "RuntimeDefault"
      }}
    }}
    container {{
      name  = "web"
      image = "nginx@{DIGEST}"
      security_context {{
        allow_privilege_escalation = false
        read_only_root_filesystem  = true
        capabilities {{
          drop = ["ALL"]
        }}
      }}
      resources {{
        limits = {{
          cpu    = "500m"
          memory = "128Mi"
        }}
        requests = {{
          cpu    = "250m"
          memory = "64Mi"
        }}
      }}
    }}
  }}
}}
"#
        ),
        &format!(
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  automountServiceAccountToken: false\n  securityContext:\n    runAsNonRoot: true\n    runAsUser: 10001\n    seccompProfile:\n      type: RuntimeDefault\n  containers:\n  - name: web\n    image: nginx@{DIGEST}\n    securityContext:\n      allowPrivilegeEscalation: false\n      readOnlyRootFilesystem: true\n      capabilities:\n        drop: [ALL]\n    resources:\n      limits:\n        cpu: 500m\n        memory: 128Mi\n      requests:\n        cpu: 250m\n        memory: 64Mi\n"
        ),
    );
    assert_eq!(found, Vec::<String>::new());
}

#[test]
fn host_access_settings_match_their_manifest() {
    let found = same(
        r#"resource "kubernetes_pod" "agent" {
  metadata {
    name = "agent"
  }
  spec {
    host_pid     = true
    host_ipc     = true
    host_network = true
    security_context {
      sysctl {
        name  = "kernel.msgmax"
        value = "65536"
      }
    }
    container {
      name  = "agent"
      image = "busybox:1.36"
      security_context {
        privileged = true
        capabilities {
          add = ["SYS_ADMIN", "NET_RAW"]
        }
      }
      port {
        container_port = 80
        host_port      = 8080
      }
      env {
        name  = "DB_PASSWORD"
        value = "correct-horse-battery-staple"
      }
      volume_mount {
        name       = "sock"
        mount_path = "/var/run/docker.sock"
      }
    }
    volume {
      name = "sock"
      host_path {
        path = "/var/run/docker.sock"
      }
    }
  }
}
"#,
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: agent\nspec:\n  hostPID: true\n  hostIPC: true\n  hostNetwork: true\n  securityContext:\n    sysctls:\n    - name: kernel.msgmax\n      value: \"65536\"\n  containers:\n  - name: agent\n    image: busybox:1.36\n    securityContext:\n      privileged: true\n      capabilities:\n        add: [SYS_ADMIN, NET_RAW]\n    ports:\n    - containerPort: 80\n      hostPort: 8080\n    env:\n    - name: DB_PASSWORD\n      value: correct-horse-battery-staple\n    volumeMounts:\n    - name: sock\n      mountPath: /var/run/docker.sock\n  volumes:\n  - name: sock\n    hostPath:\n      path: /var/run/docker.sock\n",
    );
    for rule in [
        "host-namespaces",
        "privileged",
        "dangerous-capabilities",
        "host-path",
        "host-port",
        "unsafe-sysctl",
        "hardcoded-secret",
    ] {
        assert!(found.iter().any(|r| r == rule), "{rule}: {found:?}");
    }
}

#[test]
fn workload_templates_match_their_manifests() {
    same(
        r#"resource "kubernetes_deployment_v1" "web" {
  depends_on       = [kubernetes_namespace.web]
  wait_for_rollout = false
  lifecycle {
    ignore_changes = [metadata]
  }
  metadata {
    name = "web"
  }
  spec {
    replicas = 2
    selector {
      match_labels = {
        app = "web"
      }
    }
    template {
      metadata {
        labels = {
          app = "web"
        }
      }
      spec {
        init_container {
          name  = "init"
          image = "busybox:1.36"
        }
        container {
          name  = "web"
          image = "nginx:1.27"
          security_context {
            allow_privilege_escalation = true
          }
        }
      }
    }
  }
}
"#,
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  replicas: 2\n  selector:\n    matchLabels:\n      app: web\n  template:\n    metadata:\n      labels:\n        app: web\n    spec:\n      initContainers:\n      - name: init\n        image: busybox:1.36\n      containers:\n      - name: web\n        image: nginx:1.27\n        securityContext:\n          allowPrivilegeEscalation: true\n",
    );
    same(
        r#"resource "kubernetes_cron_job_v1" "nightly" {
  metadata {
    name = "nightly"
  }
  spec {
    schedule = "0 1 * * *"
    job_template {
      metadata {}
      spec {
        template {
          metadata {}
          spec {
            restart_policy = "OnFailure"
            container {
              name  = "job"
              image = "busybox:1.36"
              security_context {
                run_as_user = 0
              }
            }
          }
        }
      }
    }
  }
}
"#,
        "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: nightly\nspec:\n  schedule: \"0 1 * * *\"\n  jobTemplate:\n    metadata: {}\n    spec:\n      template:\n        metadata: {}\n        spec:\n          restartPolicy: OnFailure\n          containers:\n          - name: job\n            image: busybox:1.36\n            securityContext:\n              runAsUser: 0\n",
    );
}

#[test]
fn rbac_and_services_match_their_manifests() {
    let found = same(
        r#"resource "kubernetes_cluster_role" "ops" {
  metadata {
    name = "ops"
  }
  rule {
    api_groups = [""]
    resources  = ["secrets", "pods"]
    verbs      = ["*"]
  }
  rule {
    api_groups = ["apps"]
    resources  = ["deployments"]
    verbs      = ["create", "patch"]
  }
}

resource "kubernetes_cluster_role_binding" "ops" {
  metadata {
    name = "ops"
  }
  role_ref {
    api_group = "rbac.authorization.k8s.io"
    kind      = "ClusterRole"
    name      = "cluster-admin"
  }
  subject {
    kind      = "Group"
    name      = "ops"
    api_group = "rbac.authorization.k8s.io"
  }
}

resource "kubernetes_service" "web" {
  metadata {
    name = "web"
  }
  spec {
    type     = "NodePort"
    selector = {
      app = "web"
    }
    port {
      port      = 80
      node_port = 30080
    }
  }
}
"#,
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: ops\nrules:\n- apiGroups: [\"\"]\n  resources: [secrets, pods]\n  verbs: [\"*\"]\n- apiGroups: [apps]\n  resources: [deployments]\n  verbs: [create, patch]\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: ops\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: cluster-admin\nsubjects:\n- kind: Group\n  name: ops\n  apiGroup: rbac.authorization.k8s.io\n---\napiVersion: v1\nkind: Service\nmetadata:\n  name: web\nspec:\n  type: NodePort\n  selector:\n    app: web\n  ports:\n  - port: 80\n    nodePort: 30080\n",
    );
    for rule in [
        "rbac-wildcard",
        "rbac-secrets",
        "privileged-binding",
        "node-port",
    ] {
        assert!(found.iter().any(|r| r == rule), "{rule}: {found:?}");
    }
}

#[test]
fn load_balancer_scope_matches_the_service_manifest() {
    for resource in ["kubernetes_service", "kubernetes_service_v1"] {
        let tf = format!(
            r#"resource "{resource}" "web" {{
  metadata {{
    name = "web"
    annotations = {{
      "service.beta.kubernetes.io/aws-load-balancer-scheme" = "internet-facing"
    }}
  }}
  spec {{
    type = "LoadBalancer"
    port {{ port = 443 }}
  }}
}}
"#
        );
        let yaml = "apiVersion: v1
kind: Service
metadata:
  name: web
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-scheme: internet-facing
spec:
  type: LoadBalancer
  ports: [{port: 443}]
";
        assert_eq!(same(&tf, yaml), ["external-load-balancer"]);
        assert!(same(
            &tf.replace("internet-facing", "internal"),
            &yaml.replace("internet-facing", "internal"),
        )
        .is_empty());
    }
}

/// KICS and older configurations write blocks in attribute syntax, and provider v1 wrote
/// `limits` as a block; both read as the same manifest.
#[test]
fn attribute_syntax_and_limit_blocks_match_their_manifest() {
    let manifest = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n  - name: a\n    image: nginx:1.27\n    securityContext:\n      privileged: true\n    resources:\n      limits:\n        cpu: \"1\"\n        memory: 1Gi\n  - name: b\n    image: nginx:1.27\n";
    let found = same(
        r#"resource "kubernetes_pod" "web" {
  metadata {
    name = "web"
  }
  spec {
    container = [
      {
        name  = "a"
        image = "nginx:1.27"
        security_context = {
          privileged = true
        }
        resources = {
          limits = {
            cpu    = "1"
            memory = "1Gi"
          }
        }
      },
      {
        name  = "b"
        image = "nginx:1.27"
      },
    ]
  }
}
"#,
        manifest,
    );
    assert!(found.iter().any(|r| r == "privileged"), "{found:?}");
    same(
        r#"resource "kubernetes_pod" "web" {
  metadata {
    name = "web"
  }
  spec {
    container {
      name  = "a"
      image = "nginx:1.27"
      security_context {
        privileged = true
      }
      resources {
        limits {
          cpu    = "1"
          memory = "1Gi"
        }
      }
    }
    container {
      name  = "b"
      image = "nginx:1.27"
    }
  }
}
"#,
        manifest,
    );
}

#[test]
fn findings_point_at_the_terraform_setting() {
    let result = scan_terraform(
        r#"resource "kubernetes_pod" "web" {
  metadata {
    name = "web"
  }
  spec {
    container {
      name  = "web"
      image = "nginx:1.27"
      security_context {
        privileged = true
      }
    }
  }
}
"#,
    );
    let row = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["rule"] == "privileged")
        .unwrap_or_else(|| panic!("{result}"));
    assert_eq!(row["line"], 10, "{row}");
    assert_eq!(row["object"], "kubernetes_pod.web", "{row}");
    let image = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["rule"] == "unpinned-image")
        .unwrap_or_else(|| panic!("{result}"));
    assert_eq!(image["line"], 8, "{image}");
}

const POD: &str = r#"resource "kubernetes_pod" "web" {
  metadata {
    name = "web"
  }
  spec {
    container {
      name  = "web"
      image = "nginx:1.27"
      SETTING
    }
  }
}
"#;

fn pod(setting: &str) -> String {
    POD.replace("SETTING", setting)
}

/// A setting the rules read that cannot be read exactly leaves the whole object unchecked,
/// never clean and never a finding.
#[test]
fn unreadable_objects_are_unchecked() {
    let cases: [(String, &str); 12] = [
        (pod("security_context {\n privileged = var.privileged\n}"), "value"),
        (pod("security_context {\n privileged = \"${var.mode}\"\n}"), "value"),
        (pod("security_context {\n capabilities {\n add = [var.cap]\n}\n}"), "value"),
        (
            pod("security_context {\n privileged = false\n}\nsecurity_context {\n privileged = true\n}"),
            "security_context",
        ),
        (
            pod("security_context {\n privileged = false\n}\nsecurity_context = {\n privileged = true\n}"),
            "security_context",
        ),
        (
            pod("dynamic \"security_context\" {\n for_each = [1]\n content {\n privileged = true\n }\n}"),
            "security_context",
        ),
        (pod("env {\n name = var.name\n value = \"x\"\n}"), "value"),
        (
            POD.replace("SETTING", "")
                .replace("name = \"web\"\n  }", "name = \"web\"\n    annotations = {\n      seccomp.security.alpha.kubernetes.io/pod = \"unconfined\"\n    }\n  }"),
            "value",
        ),
        (
            format!(
                "terraform {{\n  required_providers {{\n    kubernetes = {{\n      source = \"example/kubernetes\"\n    }}\n  }}\n}}\n{}",
                pod("")
            ),
            "provider",
        ),
        (POD.replace("SETTING", "").replace("  metadata {", "  provider = kubernetes.east[0]\n  metadata {"), "provider"),
        (POD.replace("SETTING", "").replace("  metadata {", "  provider = google\n  metadata {"), "provider"),
        (POD.replace("SETTING", "").replace("    container {", "    containers = []\n    container {"), "block"),
    ];
    for (terraform, value) in cases {
        let result = scan_terraform(&terraform);
        assert_eq!(result["findings"], json!([]), "{terraform}\n{result}");
        assert_eq!(result["status"], "incomplete", "{terraform}\n{result}");
        // A `terraform` block adds rows of its own; the pod's row is the one that matters.
        let rows: Vec<_> = result["unchecked"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["object"] != "terraform" && row["object"] != "required_providers")
            .map(|row| {
                (
                    row["object"].as_str().unwrap(),
                    row["value"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            rows,
            [("kubernetes_pod.web", value)],
            "{terraform}\n{result}"
        );
    }
}

#[test]
fn expanded_resources_are_unchecked() {
    for meta in ["count = 2", "for_each = toset([\"a\"])"] {
        let terraform = POD
            .replace("SETTING", "security_context {\n privileged = true\n}")
            .replace("  metadata {", &format!("  {meta}\n  metadata {{"));
        let result = scan_terraform(&terraform);
        assert_eq!(result["findings"], json!([]), "{terraform}\n{result}");
        assert_eq!(result["status"], "incomplete", "{terraform}\n{result}");
    }
}

/// Computed names, labels, selectors, ports and environment values are read by no rule, so the
/// object is checked as if they were absent. A computed image or namespace is read by a rule
/// that only reports when it is present: the rest is checked and the setting is unchecked.
#[test]
fn computed_settings_no_rule_needs_keep_the_object_checked() {
    let literal = rules(&scan_terraform(&pod("")));
    let computed = r#"resource "kubernetes_pod" "web" {
  metadata {
    name = "${var.prefix}-web"
    labels = {
      app = var.app
    }
  }
  spec {
    service_account_name = kubernetes_service_account.web.metadata[0].name
    container {
      name  = var.name
      image = "nginx:1.27"
      port {
        container_port = var.port
      }
      env {
        name  = "TOKEN"
        value = var.token
      }
      env {
        name = "PASSWORD"
        value_from {
          secret_key_ref {
            name = kubernetes_secret.db.metadata[0].name
            key  = var.key
          }
        }
      }
      env_from {
        config_map_ref {
          name = var.config
        }
      }
      volume_mount {
        name       = "creds"
        mount_path = "/creds"
      }
    }
    volume {
      name = "creds"
      secret {
        secret_name = var.secret
      }
    }
  }
  timeouts {
    create = var.timeout
  }
}
"#;
    let result = scan_terraform(computed);
    assert_unchecked(&result, &[]);
    assert_eq!(rules(&result), literal, "{result}");

    let result = scan_terraform(
        &POD.replace("\"nginx:1.27\"", "var.image")
            .replace("SETTING", ""),
    );
    let mut expected = literal.clone();
    expected.retain(|rule| rule != "unpinned-image");
    assert_eq!(rules(&result), expected, "{result}");
    assert_unchecked(&result, &[("kubernetes_pod.web", "image")]);
    assert_eq!(result["status"], "issues-found", "{result}");

    let result = scan_terraform(
        &POD.replace(
            "name = \"web\"\n  }",
            "name = \"web\"\n    namespace = var.namespace\n  }",
        )
        .replace("SETTING", ""),
    );
    assert_eq!(rules(&result), literal, "{result}");
    assert_unchecked(&result, &[("kubernetes_pod.web", "namespace")]);
}

/// `secret` is a list on a service account but a single volume source in a pod, and
/// `required_during_scheduling_ignored_during_execution` is a list only under pod affinity.
#[test]
fn lists_that_depend_on_their_parent_match_their_manifest() {
    same(
        r#"resource "kubernetes_service_account" "web" {
  metadata {
    name = "web"
  }
  secret {
    name = "one"
  }
  secret {
    name = "two"
  }
}

resource "kubernetes_pod" "web" {
  metadata {
    name = "web"
  }
  spec {
    affinity {
      pod_anti_affinity {
        required_during_scheduling_ignored_during_execution {
          topology_key = "kubernetes.io/hostname"
        }
        required_during_scheduling_ignored_during_execution {
          topology_key = "topology.kubernetes.io/zone"
        }
      }
    }
    container {
      name  = "web"
      image = "nginx:1.27"
    }
    volume {
      name = "creds"
      secret {
        secret_name = "creds"
      }
    }
  }
}
"#,
        "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: web\nsecrets:\n- name: one\n- name: two\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  affinity:\n    podAntiAffinity:\n      requiredDuringSchedulingIgnoredDuringExecution:\n      - topologyKey: kubernetes.io/hostname\n      - topologyKey: topology.kubernetes.io/zone\n  containers:\n  - name: web\n    image: nginx:1.27\n  volumes:\n  - name: creds\n    secret:\n      secretName: creds\n",
    );
}

/// Map settings keep their keys as written: a `data` key is not turned into camel case.
#[test]
fn map_keys_match_their_manifest() {
    let found = same(
        r#"resource "kubernetes_config_map_v1" "app" {
  metadata {
    name = "app"
    labels = {
      app_name = "app"
    }
  }
  data = {
    db_password = "correct-horse-battery-staple"
    log_level   = "debug"
  }
}
"#,
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app\n  labels:\n    app_name: app\ndata:\n  db_password: correct-horse-battery-staple\n  log_level: debug\n",
    );
    assert_eq!(found, ["hardcoded-secret"]);
}

/// A hardened pod with one container (`NAME`), pod annotations (`ANNOTATIONS`), extra pod
/// settings (`PODCTX`) and extra container settings (`SETTING`).
const HARDENED: &str = r#"resource "kubernetes_pod" "web" {
  metadata {
    name = "web"
    annotations = {
      ANNOTATIONS
    }
  }
  spec {
    automount_service_account_token = false
    security_context {
      run_as_non_root = true
      run_as_user     = 10001
      PODCTX
    }
    container {
      name  = NAME
      image = "nginx@DIGEST"
      security_context {
        allow_privilege_escalation = false
        read_only_root_filesystem  = true
        capabilities {
          drop = ["ALL"]
        }
      }
      resources {
        limits = {
          cpu    = "500m"
          memory = "128Mi"
        }
      }
      SETTING
    }
    VOLUMES
  }
}
"#;

const HARDENED_YAML: &str = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n  annotations:\n    ANNOTATIONS\nspec:\n  automountServiceAccountToken: false\n  securityContext:\n    runAsNonRoot: true\n    runAsUser: 10001\n    PODCTX\n  containers:\n  - name: app\n    image: nginx@DIGEST\n    securityContext:\n      allowPrivilegeEscalation: false\n      readOnlyRootFilesystem: true\n      capabilities:\n        drop: [ALL]\n    resources:\n      limits:\n        cpu: 500m\n        memory: 128Mi\n    SETTING\n  VOLUMES\n";

fn hardened(template: &str, parts: &[(&str, &str)]) -> String {
    let mut out = template.replace("DIGEST", DIGEST);
    for (slot, value) in parts {
        out = out.replace(slot, value);
    }
    for slot in ["ANNOTATIONS", "PODCTX", "SETTING", "VOLUMES"] {
        out = out.replace(slot, "");
    }
    out
}

/// AppArmor and seccomp annotations name the container they apply to. With a computed container
/// name those two rules can't be decided: the name gets an unchecked row, and the rules neither
/// pass silently nor report a profile the annotation sets.
#[test]
fn per_container_annotations_with_a_computed_name_are_unchecked() {
    let apparmor = "\"container.apparmor.security.beta.kubernetes.io/app\" = \"unconfined\"";
    let apparmor_yaml = "container.apparmor.security.beta.kubernetes.io/app: unconfined";
    let pod_seccomp = "seccomp_profile {\n type = \"RuntimeDefault\"\n }";
    let pod_seccomp_yaml = "seccompProfile:\n      type: RuntimeDefault";
    let seccomp = "\"container.seccomp.security.alpha.kubernetes.io/app\" = \"runtime/default\"";
    let seccomp_yaml = "container.seccomp.security.alpha.kubernetes.io/app: runtime/default";

    // With the name written out, Terraform and YAML agree.
    let found = same(
        &hardened(
            HARDENED,
            &[
                ("NAME", "\"app\""),
                ("ANNOTATIONS", apparmor),
                ("PODCTX", pod_seccomp),
            ],
        ),
        &hardened(
            HARDENED_YAML,
            &[("ANNOTATIONS", apparmor_yaml), ("PODCTX", pod_seccomp_yaml)],
        ),
    );
    assert_eq!(found, ["apparmor"]);
    let found = same(
        &hardened(HARDENED, &[("NAME", "\"app\""), ("ANNOTATIONS", seccomp)]),
        &hardened(HARDENED_YAML, &[("ANNOTATIONS", seccomp_yaml)]),
    );
    assert_eq!(found, Vec::<String>::new());

    // Computed, the high-severity AppArmor rule is unchecked rather than passed.
    let result = scan_terraform(&hardened(
        HARDENED,
        &[
            ("NAME", "var.name"),
            ("ANNOTATIONS", apparmor),
            ("PODCTX", pod_seccomp),
        ],
    ));
    assert_unchecked(&result, &[("kubernetes_pod.web", "container name")]);
    assert_eq!(rules(&result), Vec::<String>::new(), "{result}");
    assert_eq!(result["unchecked"][0]["line"], 18, "{result}");

    // And no seccomp finding for a container whose annotation may set its profile.
    let result = scan_terraform(&hardened(
        HARDENED,
        &[("NAME", "var.name"), ("ANNOTATIONS", seccomp)],
    ));
    assert_unchecked(&result, &[("kubernetes_pod.web", "container name")]);
    assert_eq!(rules(&result), Vec::<String>::new(), "{result}");

    // An init container's computed name is read the same way; a named container keeps its own
    // findings.
    let result = scan_terraform(&hardened(
        HARDENED,
        &[
            ("NAME", "\"app\""),
            ("ANNOTATIONS", seccomp),
            (
                "VOLUMES",
                "init_container {\n name = local.init\n image = \"busybox@DIGEST\"\n security_context {\n allow_privilege_escalation = false\n read_only_root_filesystem = true\n capabilities {\n drop = [\"ALL\"]\n }\n }\n resources {\n limits = {\n cpu = \"500m\"\n memory = \"128Mi\"\n }\n }\n }",
            ),
        ],
    )
    .replace("DIGEST", DIGEST));
    assert_unchecked(&result, &[("kubernetes_pod.web", "container name")]);
    assert_eq!(rules(&result), Vec::<String>::new(), "{result}");
    let result = scan_terraform(&hardened(
        HARDENED,
        &[
            ("NAME", "\"sidecar\""),
            ("ANNOTATIONS", seccomp),
            (
                "VOLUMES",
                "init_container {\n name = local.init\n image = \"busybox@DIGEST\"\n security_context {\n allow_privilege_escalation = false\n read_only_root_filesystem = true\n capabilities {\n drop = [\"ALL\"]\n }\n }\n resources {\n limits = {\n cpu = \"500m\"\n memory = \"128Mi\"\n }\n }\n }",
            ),
        ],
    )
    .replace("DIGEST", DIGEST));
    assert_unchecked(&result, &[("kubernetes_pod.web", "container name")]);
    assert_eq!(rules(&result), ["seccomp"], "{result}");
    assert_eq!(result["findings"][0]["container"], "sidecar", "{result}");

    // Without a per-container annotation the name is not read, and the object stays checked.
    let result = scan_terraform(&hardened(
        HARDENED,
        &[
            ("NAME", "var.name"),
            (
                "ANNOTATIONS",
                "\"seccomp.security.alpha.kubernetes.io/pod\" = \"runtime/default\"",
            ),
        ],
    ));
    assert_unchecked(&result, &[]);
    assert_eq!(rules(&result), Vec::<String>::new(), "{result}");
}

/// Kubernetes mounts downward-API volumes read-only, so one mounted over a system directory is
/// not a writable system mount.
#[test]
fn downward_api_volumes_are_read_only() {
    let found = same(
        &hardened(
            HARDENED,
            &[
                ("NAME", "\"app\""),
                ("PODCTX", "seccomp_profile {\n type = \"RuntimeDefault\"\n }"),
                ("SETTING", "volume_mount {\n name = \"info\"\n mount_path = \"/etc\"\n }"),
                (
                    "VOLUMES",
                    "volume {\n name = \"info\"\n downward_api {\n items {\n path = \"labels\"\n field_ref {\n field_path = \"metadata.labels\"\n }\n }\n }\n }",
                ),
            ],
        ),
        &hardened(
            HARDENED_YAML,
            &[
                ("PODCTX", "seccompProfile:\n      type: RuntimeDefault"),
                ("SETTING", "volumeMounts:\n    - name: info\n      mountPath: /etc"),
                (
                    "VOLUMES",
                    "volumes:\n  - name: info\n    downwardAPI:\n      items:\n      - path: labels\n        fieldRef:\n          fieldPath: metadata.labels",
                ),
            ],
        ),
    );
    assert_eq!(found, Vec::<String>::new());

    // The same mount of a writable volume is still reported.
    let found = same(
        &hardened(
            HARDENED,
            &[
                ("NAME", "\"app\""),
                (
                    "PODCTX",
                    "seccomp_profile {\n type = \"RuntimeDefault\"\n }",
                ),
                (
                    "SETTING",
                    "volume_mount {\n name = \"info\"\n mount_path = \"/etc\"\n }",
                ),
                ("VOLUMES", "volume {\n name = \"info\"\n empty_dir {}\n }"),
            ],
        ),
        &hardened(
            HARDENED_YAML,
            &[
                ("PODCTX", "seccompProfile:\n      type: RuntimeDefault"),
                (
                    "SETTING",
                    "volumeMounts:\n    - name: info\n      mountPath: /etc",
                ),
                ("VOLUMES", "volumes:\n  - name: info\n    emptyDir: {}"),
            ],
        ),
    );
    assert_eq!(found, ["writable-system-mount"]);
}

fn scan_code(terraform: &str) -> (i32, Value) {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.tf", terraform);
    let (code, result) = scan(dir.path(), &["main.tf"], "--json");
    assert_eq!(result["errors"], json!([]), "{terraform}\n{result}");
    (code, result)
}

/// A computed container name leaves alone every finding its annotations can't change: profiles
/// set by the container's or the pod's own settings win over annotations, an AppArmor annotation
/// says nothing about seccomp, and a workload's own annotations are not the pod's.
#[test]
fn computed_names_keep_findings_the_name_cannot_change() {
    let apparmor = "\"container.apparmor.security.beta.kubernetes.io/app\" = \"runtime/default\"";
    let seccomp = "\"container.seccomp.security.alpha.kubernetes.io/app\" = \"runtime/default\"";
    let unconfined_container = hardened(HARDENED, &[("ANNOTATIONS", apparmor)]).replace(
        "drop = [\"ALL\"]\n        }",
        "drop = [\"ALL\"]\n        }\n        seccomp_profile {\n          type = \"Unconfined\"\n        }",
    );
    let deployment = format!(
        r#"resource "kubernetes_deployment" "web" {{
  metadata {{
    name = "web"
    annotations = {{
      {seccomp}
    }}
  }}
  spec {{
    selector {{
      match_labels = {{
        app = "web"
      }}
    }}
    template {{
      metadata {{
        labels = {{
          app = "web"
        }}
      }}
      spec {{
        automount_service_account_token = false
        security_context {{
          run_as_non_root = true
          run_as_user     = 10001
        }}
        container {{
          name  = NAME
          image = "nginx@{DIGEST}"
          security_context {{
            allow_privilege_escalation = false
            read_only_root_filesystem  = true
            capabilities {{
              drop = ["ALL"]
            }}
          }}
          resources {{
            limits = {{
              cpu    = "500m"
              memory = "128Mi"
            }}
          }}
        }}
      }}
    }}
  }}
}}
"#
    );
    let cases = [
        // The container's own seccomp profile is Unconfined (high), whatever its name.
        (unconfined_container, "high"),
        // The pod's seccomp profile wins over the container's seccomp annotation.
        (
            hardened(
                HARDENED,
                &[
                    ("ANNOTATIONS", seccomp),
                    ("PODCTX", "seccomp_profile {\n type = \"Unconfined\"\n }"),
                ],
            ),
            "high",
        ),
        // An AppArmor annotation can't set seccomp: the profile is unset (low).
        (hardened(HARDENED, &[("ANNOTATIONS", apparmor)]), "low"),
        // The rules read the pod template's annotations, not the Deployment's.
        (deployment, "low"),
    ];
    for (template, severity) in cases {
        let (literal_code, literal) = scan_code(&template.replace("NAME", "\"app\""));
        let (code, computed) = scan_code(&template.replace("NAME", "var.name"));
        assert_unchecked(&literal, &[]);
        assert_unchecked(&computed, &[]);
        assert_eq!(rules(&literal), ["seccomp"], "{template}\n{literal}");
        assert_eq!(
            details(&computed),
            details(&literal),
            "{template}\n{computed}"
        );
        assert_eq!(computed["findings"][0]["severity"], severity, "{computed}");
        assert_eq!((code, literal_code), (3, 3), "{computed}");
    }
}

/// A pod of `count` hardened containers named by `name`, then a privileged one named "last",
/// with the given annotation lines and `volumes` hostPath volumes, as Terraform and as the
/// YAML manifest it applies.
fn big_pod(
    annotations: &[(String, &str)],
    count: usize,
    name: &str,
    volumes: usize,
) -> (String, String) {
    let image = format!("nginx@{DIGEST}");
    let mut terraform = String::from(
        "resource \"kubernetes_pod\" \"big\" {\n  metadata {\n    name      = \"big\"\n    namespace = \"apps\"\n    annotations = {\n",
    );
    let mut manifest = String::from(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: big\n  namespace: apps\n  annotations:\n",
    );
    for (key, value) in annotations {
        terraform += &format!("      \"{key}\" = \"{value}\"\n");
        manifest += &format!("    {key}: {value}\n");
    }
    terraform += "    }\n  }\n  spec {\n    automount_service_account_token = false\n";
    manifest += "spec:\n  automountServiceAccountToken: false\n";
    if volumes > 0 {
        manifest += "  volumes:\n";
    }
    for i in 0..volumes {
        terraform += &format!(
            "    volume {{\n      name = \"v{i}\"\n      host_path {{\n        path = \"/etc\"\n      }}\n    }}\n"
        );
        manifest += &format!("  - name: v{i}\n    hostPath:\n      path: /etc\n");
    }
    manifest += "  containers:\n";
    for i in 0..count {
        let name = name.replace("N", &i.to_string());
        terraform += &format!(
            "    container {{\n      name  = {name}\n      image = \"{image}\"\n      security_context {{\n        allow_privilege_escalation = false\n        read_only_root_filesystem  = true\n        run_as_non_root            = true\n        capabilities {{\n          drop = [\"ALL\"]\n        }}\n        seccomp_profile {{\n          type = \"RuntimeDefault\"\n        }}\n      }}\n      resources {{\n        limits = {{\n          cpu    = \"1\"\n          memory = \"1Gi\"\n        }}\n      }}\n    }}\n"
        );
        manifest += &format!(
            "  - name: {name}\n    image: \"{image}\"\n    securityContext:\n      allowPrivilegeEscalation: false\n      readOnlyRootFilesystem: true\n      runAsNonRoot: true\n      capabilities:\n        drop: [ALL]\n      seccompProfile:\n        type: RuntimeDefault\n    resources:\n      limits:\n        cpu: \"1\"\n        memory: 1Gi\n"
        );
    }
    terraform += &format!(
        "    container {{\n      name  = \"last\"\n      image = \"{image}\"\n      security_context {{\n        privileged = true\n      }}\n    }}\n  }}\n}}\n"
    );
    manifest += &format!(
        "  - name: last\n    image: \"{image}\"\n    securityContext:\n      privileged: true\n"
    );
    (terraform, manifest)
}

fn scan_file(file: &str, text: &str) -> (i32, Value) {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), file, text);
    scan(dir.path(), &[file], "--json")
}

fn assert_not_checked(code: i32, result: &Value) {
    assert_eq!(code, 2, "{result}");
    assert_eq!(result["findings"], json!([]), "{result}");
    assert_eq!(result["unchecked"], json!([]), "{result}");
    let errors = result["errors"].as_array().unwrap();
    assert_eq!(errors.len(), 1, "{result}");
    let error = errors[0]["error"].as_str().unwrap();
    assert!(error.contains("needs too much work to check"), "{result}");
}

/// A resource that uses up the work budget is checked only in part, and the part can miss a
/// privileged container. Like the same pod as YAML it is an error (exit 2), never clean.
#[test]
fn an_object_over_the_work_budget_is_not_checked() {
    let annotations: Vec<(String, &str)> = (0..600)
        .map(|i| {
            let key = format!("example.com/some-long-annotation-key-for-team-and-owner-{i:04}");
            (key, "v")
        })
        .collect();
    // Under the budget both forms find the privileged container.
    let (terraform, manifest) = big_pod(&annotations, 250, "\"cN\"", 0);
    let (code, result) = scan_file("main.tf", &terraform);
    assert_eq!((code, &result["errors"]), (3, &json!([])), "{result}");
    assert!(
        rules(&result).contains(&"privileged".to_owned()),
        "{result}"
    );
    let (_, yaml) = scan_file("pod.yaml", &manifest);
    assert_eq!(rules(&result), rules(&yaml));
    // Over it, neither form is a result.
    let (terraform, manifest) = big_pod(&annotations, 400, "\"cN\"", 0);
    let (code, result) = scan_file("main.tf", &terraform);
    assert_not_checked(code, &result);
    let (code, yaml) = scan_file("pod.yaml", &manifest);
    assert_not_checked(code, &yaml);
    // The checks run again with each name a computed container name could take. Here only the
    // run with the annotation's name finds AppArmor `unconfined` in every container and uses up
    // the budget: a partial run is not a result either, and must not drop `privileged`.
    let mut annotations: Vec<(String, &str)> = annotations.into_iter().take(50).collect();
    let apparmor = "container.apparmor.security.beta.kubernetes.io/app";
    annotations.push((apparmor.to_owned(), "unconfined"));
    let (terraform, _) = big_pod(&annotations, 2750, "var.name", 0);
    let (code, result) = scan_file("main.tf", &terraform);
    assert_not_checked(code, &result);
}

/// The checks run again with each name a computed container name could take, and all the runs
/// share the one work budget of the object. With a work budget per run, a 2 MB file of many
/// such names and many findings took minutes to scan, though each run was under the budget.
#[test]
fn reruns_for_computed_names_share_the_work_budget() {
    let apparmor = |count: usize| -> Vec<(String, &str)> {
        (0..count)
            .map(|i| {
                let key = format!("container.apparmor.security.beta.kubernetes.io/a{i}");
                (key, "runtime/default")
            })
            .collect()
    };
    // Each run costs about a fifth of the budget: three runs are under it, ten are over.
    let (terraform, _) = big_pod(&apparmor(2), 1, "var.name", 3000);
    let (code, result) = scan_file("main.tf", &terraform);
    assert_eq!((code, &result["errors"]), (3, &json!([])), "{result}");
    assert!(
        rules(&result).contains(&"privileged".to_owned()),
        "{result}"
    );
    let (terraform, _) = big_pod(&apparmor(9), 1, "var.name", 3000);
    let (code, result) = scan_file("main.tf", &terraform);
    assert_not_checked(code, &result);
}

#[test]
fn pod_security_policy_matches_its_manifest_in_both_versions() {
    for resource in [
        "kubernetes_pod_security_policy",
        "kubernetes_pod_security_policy_v1beta1",
    ] {
        // Hardened policy: clean in both Terraform and YAML, including repeated list blocks.
        let clean_tf = format!(
            r#"resource "{resource}" "restricted" {{
  metadata {{
    name = "restricted"
  }}
  spec {{
    privileged                 = false
    allow_privilege_escalation = false
    host_network               = false
    host_pid                   = false
    host_ipc                   = false
    read_only_root_filesystem  = true
    required_drop_capabilities = ["ALL"]
    allowed_capabilities       = ["NET_BIND_SERVICE"]
    allowed_unsafe_sysctls     = ["net.ipv4.tcp_syncookies"]
    volumes                    = ["configMap", "emptyDir", "hostPath"]
    allowed_host_paths {{
      path_prefix = "/var/log/app"
      read_only   = true
    }}
    allowed_host_paths {{
      path_prefix = "/etc/ssl/certs"
      read_only   = true
    }}
    allowed_flex_volumes {{
      driver = "example/a"
    }}
    allowed_flex_volumes {{
      driver = "example/b"
    }}
    host_ports {{
      min = 8080
      max = 8080
    }}
    host_ports {{
      min = 8443
      max = 8443
    }}
    run_as_user {{
      rule = "MustRunAs"
      range {{
        min = 1000
        max = 2000
      }}
      range {{
        min = 3000
        max = 4000
      }}
    }}
    run_as_group {{
      rule = "MustRunAs"
      range {{
        min = 1000
        max = 2000
      }}
      range {{
        min = 3000
        max = 4000
      }}
    }}
    supplemental_groups {{
      rule = "MustRunAs"
      range {{
        min = 1000
        max = 65535
      }}
    }}
    fs_group {{
      rule = "MustRunAs"
      range {{
        min = 1000
        max = 65535
      }}
    }}
    se_linux {{
      rule = "RunAsAny"
    }}
  }}
}}
"#
        );
        let clean_yaml = r#"apiVersion: policy/v1beta1
kind: PodSecurityPolicy
metadata:
  name: restricted
spec:
  privileged: false
  allowPrivilegeEscalation: false
  hostNetwork: false
  hostPID: false
  hostIPC: false
  readOnlyRootFilesystem: true
  requiredDropCapabilities: [ALL]
  allowedCapabilities: [NET_BIND_SERVICE]
  allowedUnsafeSysctls: [net.ipv4.tcp_syncookies]
  volumes: [configMap, emptyDir, hostPath]
  allowedHostPaths:
  - pathPrefix: /var/log/app
    readOnly: true
  - pathPrefix: /etc/ssl/certs
    readOnly: true
  allowedFlexVolumes:
  - driver: example/a
  - driver: example/b
  hostPorts:
  - min: 8080
    max: 8080
  - min: 8443
    max: 8443
  runAsUser:
    rule: MustRunAs
    ranges:
    - min: 1000
      max: 2000
    - min: 3000
      max: 4000
  runAsGroup:
    rule: MustRunAs
    ranges:
    - min: 1000
      max: 2000
    - min: 3000
      max: 4000
  supplementalGroups:
    rule: MustRunAs
    ranges:
    - min: 1000
      max: 65535
  fsGroup:
    rule: MustRunAs
    ranges:
    - min: 1000
      max: 65535
  seLinux:
    rule: RunAsAny
"#;
        assert!(same(&clean_tf, clean_yaml).is_empty(), "{resource}");

        // Permissive policy: every PSP rule matches its YAML manifest one-for-one.
        let open_tf = format!(
            r#"resource "{resource}" "open" {{
  metadata {{
    name = "open"
  }}
  spec {{
    privileged                 = true
    allow_privilege_escalation = true
    host_network               = true
    host_pid                   = true
    host_ipc                   = true
    allowed_capabilities       = ["SYS_ADMIN"]
    default_add_capabilities   = ["NET_ADMIN"]
    required_drop_capabilities = ["KILL"]
    allowed_unsafe_sysctls     = ["kernel.msg*"]
    allowed_proc_mount_types   = ["Default", "Unmasked"]
    volumes                    = ["hostPath"]
    allowed_host_paths {{
      path_prefix = "/etc"
      read_only   = true
    }}
    allowed_host_paths {{
      path_prefix = "/var/run"
    }}
    run_as_user {{
      rule = "RunAsAny"
    }}
    supplemental_groups {{
      rule = "MustRunAs"
      range {{
        min = 100
        max = 200
      }}
      range {{
        min = 0
        max = 10
      }}
    }}
    fs_group {{
      rule = "MayRunAs"
      range {{
        min = 0
        max = 65535
      }}
    }}
  }}
}}
"#
        );
        let open_yaml = r#"apiVersion: policy/v1beta1
kind: PodSecurityPolicy
metadata:
  name: open
spec:
  privileged: true
  allowPrivilegeEscalation: true
  hostNetwork: true
  hostPID: true
  hostIPC: true
  allowedCapabilities: [SYS_ADMIN]
  defaultAddCapabilities: [NET_ADMIN]
  requiredDropCapabilities: [KILL]
  allowedUnsafeSysctls: ["kernel.msg*"]
  allowedProcMountTypes: [Default, Unmasked]
  volumes: [hostPath]
  allowedHostPaths:
  - pathPrefix: /etc
    readOnly: true
  - pathPrefix: /var/run
  runAsUser:
    rule: RunAsAny
  supplementalGroups:
    rule: MustRunAs
    ranges:
    - min: 100
      max: 200
    - min: 0
      max: 10
  fsGroup:
    rule: MayRunAs
    ranges:
    - min: 0
      max: 65535
"#;
        let found = same(&open_tf, open_yaml);
        for rule in [
            "psp-privileged",
            "psp-host-namespaces",
            "psp-privilege-escalation",
            "psp-capabilities",
            "psp-net-raw",
            "psp-host-path",
            "psp-proc-mount",
            "psp-root",
            "psp-unsafe-sysctls",
        ] {
            assert!(
                found.iter().any(|r| r == rule),
                "{resource} missing {rule}: {found:?}"
            );
        }
    }
}

#[test]
fn pod_security_policy_attribute_syntax_empty_lists_and_lines() {
    // Attribute syntax for allowed_host_paths and range, plus unrestricted empty allowed_host_paths.
    let attr_tf = r#"resource "kubernetes_pod_security_policy" "attr" {
  metadata {
    name = "attr"
  }
  spec {
    privileged                 = false
    allow_privilege_escalation = false
    required_drop_capabilities = ["ALL"]
    volumes                    = ["hostPath"]
    allowed_host_paths         = []
    run_as_user = {
      rule = "MustRunAs"
      range = [
        { min = 0, max = 100 }
      ]
    }
  }
}
"#;
    let attr_yaml = r#"apiVersion: policy/v1beta1
kind: PodSecurityPolicy
metadata:
  name: attr
spec:
  privileged: false
  allowPrivilegeEscalation: false
  requiredDropCapabilities: [ALL]
  volumes: [hostPath]
  allowedHostPaths: []
  runAsUser:
    rule: MustRunAs
    ranges:
    - min: 0
      max: 100
"#;
    let found = same(attr_tf, attr_yaml);
    assert_eq!(found, ["psp-host-path", "psp-root"]);

    // Exact Terraform line marks on PSP findings.
    let lined = r#"resource "kubernetes_pod_security_policy" "lines" {
  metadata {
    name = "lines"
  }
  spec {
    privileged                 = true
    allow_privilege_escalation = true
    host_pid                   = true
    allowed_unsafe_sysctls     = ["kernel.msg*"]
    required_drop_capabilities = ["KILL"]
    run_as_user {
      rule = "RunAsAny"
    }
  }
}
"#;
    let result = scan_terraform(lined);
    assert_unchecked(&result, &[]);
    let line_of = |rule: &str| -> u64 {
        result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["rule"] == rule)
            .unwrap()["line"]
            .as_u64()
            .unwrap()
    };
    assert_eq!(line_of("psp-privileged"), 6);
    assert_eq!(line_of("psp-privilege-escalation"), 7);
    assert_eq!(line_of("psp-host-namespaces"), 8);
    assert_eq!(line_of("psp-unsafe-sysctls"), 9);
    assert_eq!(line_of("psp-net-raw"), 10);
    assert_eq!(line_of("psp-root"), 11);
}

#[test]
fn pod_security_policy_adversarial_and_unchecked_forms() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "computed privileged",
            r#"resource "kubernetes_pod_security_policy" "p" {
  metadata { name = "p" }
  spec { privileged = var.priv }
}"#,
            "value",
        ),
        (
            "computed capability list item",
            r#"resource "kubernetes_pod_security_policy" "p" {
  metadata { name = "p" }
  spec {
    allow_privilege_escalation = false
    required_drop_capabilities = [var.cap]
  }
}"#,
            "value",
        ),
        (
            "computed range min",
            r#"resource "kubernetes_pod_security_policy" "p" {
  metadata { name = "p" }
  spec {
    allow_privilege_escalation = false
    required_drop_capabilities = ["ALL"]
    run_as_user {
      rule = "MustRunAs"
      range {
        min = var.uid
        max = 65535
      }
    }
  }
}"#,
            "value",
        ),
        (
            "dynamic allowed_host_paths",
            r#"resource "kubernetes_pod_security_policy" "p" {
  metadata { name = "p" }
  spec {
    dynamic "allowed_host_paths" {
      for_each = var.paths
      content { path_prefix = allowed_host_paths.value }
    }
  }
}"#,
            "allowed_host_paths",
        ),
        (
            "duplicate run_as_user block",
            r#"resource "kubernetes_pod_security_policy" "p" {
  metadata { name = "p" }
  spec {
    run_as_user { rule = "MustRunAsNonRoot" }
    run_as_user { rule = "RunAsAny" }
  }
}"#,
            "run_as_user",
        ),
        (
            "dynamic range block",
            r#"resource "kubernetes_pod_security_policy" "p" {
  metadata { name = "p" }
  spec {
    run_as_user {
      rule = "MustRunAs"
      dynamic "range" {
        for_each = var.ranges
        content {
          min = 1000
          max = 2000
        }
      }
    }
  }
}"#,
            "range",
        ),
        (
            "block and attribute allowed_host_paths mixed",
            r#"resource "kubernetes_pod_security_policy" "p" {
  metadata { name = "p" }
  spec {
    allowed_host_paths = []
    allowed_host_paths {
      path_prefix = "/tmp"
      read_only   = true
    }
  }
}"#,
            "block",
        ),
        (
            "count expansion",
            r#"resource "kubernetes_pod_security_policy" "p" {
  count = 1
  metadata { name = "p" }
  spec { privileged = true }
}"#,
            "count",
        ),
        (
            "range under wrong parent repeated",
            r#"resource "kubernetes_pod_security_policy" "p" {
  metadata { name = "p" }
  spec {
    range {
      min = 1
      max = 2
    }
    range {
      min = 3
      max = 4
    }
  }
}"#,
            "range",
        ),
    ];
    for &(label, source, want_value) in cases {
        let result = scan_terraform(source);
        assert_eq!(result["findings"], json!([]), "{label}: {result}");
        let rows = result["unchecked"].as_array().unwrap();
        assert_eq!(rows.len(), 1, "{label}: {result}");
        assert_eq!(rows[0]["value"], want_value, "{label}: {result}");
    }

    // Non-existent _v1 PSP resource type stays unsupported (walks resource + nested blocks).
    let v1_psp = scan_terraform(
        r#"resource "kubernetes_pod_security_policy_v1" "p" {
  metadata { name = "p" }
  spec { privileged = true }
}"#,
    );
    assert_eq!(v1_psp["findings"], json!([]), "{v1_psp}");
    assert_unchecked(
        &v1_psp,
        &[
            ("kubernetes_pod_security_policy_v1.p", "resource"),
            ("kubernetes_pod_security_policy_v1.p.metadata", "metadata"),
            ("kubernetes_pod_security_policy_v1.p.spec", "spec"),
        ],
    );

    // Computed metadata.name is unread, so PSP stays checked.
    let computed_name = r#"resource "kubernetes_pod_security_policy" "p" {
  metadata { name = var.name }
  spec {
    privileged                 = true
    allow_privilege_escalation = false
    required_drop_capabilities = ["ALL"]
  }
}"#;
    let result = scan_terraform(computed_name);
    assert_unchecked(&result, &[]);
    assert_eq!(rules(&result), ["psp-privileged"]);
}

#[test]
fn pod_security_policy_allow_privilege_escalation_provider_default() {
    // Omitting allow_privilege_escalation (or setting it to null) sends false in the HashiCorp
    // kubernetes provider, so hardened policies stay clean in both resource versions and both
    // block and attribute syntax.
    for resource in [
        "kubernetes_pod_security_policy",
        "kubernetes_pod_security_policy_v1beta1",
    ] {
        let omitted = format!(
            r#"resource "{resource}" "safe" {{
  metadata {{ name = "safe" }}
  spec {{
    privileged                 = false
    required_drop_capabilities = ["ALL"]
    run_as_user {{ rule = "MustRunAsNonRoot" }}
    supplemental_groups {{
      rule = "MustRunAs"
      range {{
        min = 1000
        max = 65535
      }}
    }}
    fs_group {{
      rule = "MustRunAs"
      range {{
        min = 1000
        max = 65535
      }}
    }}
  }}
}}"#
        );
        let res = scan_terraform(&omitted);
        assert_unchecked(&res, &[]);
        assert_eq!(
            rules(&res),
            Vec::<String>::new(),
            "{resource} omitted: {res}"
        );

        let explicit_null = omitted.replace(
            "privileged                 = false",
            "privileged                 = false\n    allow_privilege_escalation = null",
        );
        let res = scan_terraform(&explicit_null);
        assert_unchecked(&res, &[]);
        assert_eq!(rules(&res), Vec::<String>::new(), "{resource} null: {res}");

        let explicit_false = omitted.replace(
            "privileged                 = false",
            "privileged                 = false\n    allow_privilege_escalation = false",
        );
        let res = scan_terraform(&explicit_false);
        assert_unchecked(&res, &[]);
        assert_eq!(rules(&res), Vec::<String>::new(), "{resource} false: {res}");

        let explicit_true = omitted.replace(
            "privileged                 = false",
            "privileged                 = false\n    allow_privilege_escalation = true",
        );
        let res = scan_terraform(&explicit_true);
        assert_unchecked(&res, &[]);
        assert_eq!(
            rules(&res),
            ["psp-privilege-escalation"],
            "{resource} true: {res}"
        );
        assert_eq!(res["findings"][0]["severity"], "high");
        assert_eq!(res["findings"][0]["line"], 5);

        let computed = omitted.replace(
            "privileged                 = false",
            "privileged                 = false\n    allow_privilege_escalation = var.allow_pe",
        );
        let res = scan_terraform(&computed);
        assert_eq!(res["findings"], json!([]), "{resource} computed: {res}");
        assert_unchecked(&res, &[(format!("{resource}.safe").as_str(), "value")]);

        let invalid = omitted.replace(
            "privileged                 = false",
            "privileged                 = false\n    allow_privilege_escalation = \"maybe\"",
        );
        let res = scan_terraform(&invalid);
        assert_eq!(res["findings"], json!([]), "{resource} invalid: {res}");
        assert_eq!(
            res["unchecked"][0]["reason"],
            "PodSecurityPolicy setting is not a boolean"
        );
    }

    // Attribute syntax for spec also applies the provider default for omitted and null values.
    let attr_omitted = r#"resource "kubernetes_pod_security_policy" "attr_safe" {
  metadata { name = "attr_safe" }
  spec = {
    privileged                 = false
    required_drop_capabilities = ["ALL"]
  }
}"#;
    let res = scan_terraform(attr_omitted);
    assert_unchecked(&res, &[]);
    assert_eq!(rules(&res), Vec::<String>::new(), "attr omitted: {res}");

    let attr_null = r#"resource "kubernetes_pod_security_policy" "attr_null" {
  metadata { name = "attr_null" }
  spec = {
    privileged                 = false
    allow_privilege_escalation = null
    required_drop_capabilities = ["ALL"]
  }
}"#;
    let res = scan_terraform(attr_null);
    assert_unchecked(&res, &[]);
    assert_eq!(rules(&res), Vec::<String>::new(), "attr null: {res}");

    // Missing or null spec stays unchecked (never silently defaulted).
    for (label, src) in [
        (
            "missing spec",
            r#"resource "kubernetes_pod_security_policy" "no_spec" {
  metadata { name = "no_spec" }
}"#,
        ),
        (
            "null spec",
            r#"resource "kubernetes_pod_security_policy" "null_spec" {
  metadata { name = "null_spec" }
  spec = null
}"#,
        ),
    ] {
        let res = scan_terraform(src);
        assert_eq!(res["findings"], json!([]), "{label}: {res}");
        assert!(
            !res["unchecked"].as_array().unwrap().is_empty(),
            "{label}: expected unchecked: {res}"
        );
    }
}

#[test]
fn service_account_and_binding_rules_match_their_manifests() {
    for suffix in ["", "_v1"] {
        let account = format!(
            r#"resource "kubernetes_service_account{suffix}" "jobs" {{
  metadata {{ name = "jobs" }}
  automount_service_account_token = true
}}
"#
        );
        let yaml = "apiVersion: v1
kind: ServiceAccount
metadata: {name: jobs}
automountServiceAccountToken: true
";
        assert_eq!(same(&account, yaml), ["service-account-token"]);
        assert!(same(
            &account.replace("true", "false"),
            &yaml.replace("true", "false")
        )
        .is_empty());
        for (resource, kind) in [
            ("role_binding", "RoleBinding"),
            ("cluster_role_binding", "ClusterRoleBinding"),
        ] {
            let tf = format!(
                r#"resource "kubernetes_{resource}{suffix}" "read" {{
  metadata {{ name = "read" }}
  role_ref {{
    kind = "ClusterRole"
    name = "reader"
    api_group = "rbac.authorization.k8s.io"
  }}
  subject {{
    kind = "ServiceAccount"
    name = "default"
    namespace = "jobs"
  }}
}}
"#
            );
            let yaml = format!(
                "apiVersion: rbac.authorization.k8s.io/v1
kind: {kind}
metadata: {{name: read}}
roleRef: {{kind: ClusterRole, name: reader, apiGroup: rbac.authorization.k8s.io}}
subjects: [{{kind: ServiceAccount, name: default, namespace: jobs}}]
"
            );
            assert_eq!(same(&tf, &yaml), ["default-account-binding"]);
            if kind == "ClusterRoleBinding" {
                for namespace in ["", "namespace = null"] {
                    let with_default = tf.replace(r#"namespace = "jobs""#, namespace);
                    assert_eq!(
                        same(
                            &with_default,
                            &yaml.replace("namespace: jobs", "namespace: default")
                        ),
                        ["default-account-binding"]
                    );
                }
                let empty = tf.replace(r#"namespace = "jobs""#, r#"namespace = """#);
                let result = scan_terraform(&empty);
                assert!(rules(&result).is_empty(), "{result}");
                assert_eq!(result["unchecked"].as_array().unwrap().len(), 1, "{result}");
            }
            assert!(same(
                &tf.replace("default", "worker"),
                &yaml.replace("default", "worker")
            )
            .is_empty());
        }
    }
}
