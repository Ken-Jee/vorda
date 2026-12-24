//! `vorda iac` on Kubernetes objects other than workloads: RBAC grants matched as the API server
//! matches them, bindings, Services and Ingresses, network policies compared across files, and
//! which files count as checked.

mod secrets_support;
use secrets_support::write;
use serde_json::Value;
use std::{path::Path, process::Command};

const DIGEST: &str = "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn json(cwd: &Path, args: &[&str]) -> (i32, Value) {
    let state = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_vorda"))
        .current_dir(cwd)
        .arg("--state")
        .arg(state.path().join("never-created"))
        .arg("iac")
        .args(args)
        .arg("--json")
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    (
        output.status.code().unwrap(),
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}: {stdout}")),
    )
}

/// (rule, severity, object, shown value) for every finding, sorted.
fn found(result: &Value) -> Vec<(String, String, String, String)> {
    let keys = [
        "permission",
        "setting",
        "role",
        "subject",
        "address",
        "annotation",
        "sysctl",
    ];
    let mut rows: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let shown = keys.iter().find_map(|k| f[*k].as_str()).unwrap_or("-");
            let s = |k: &str| f[k].as_str().unwrap().to_string();
            (s("rule"), s("severity"), s("object"), shown.to_string())
        })
        .collect();
    rows.sort();
    rows
}

fn row(rule: &str, severity: &str, object: &str, shown: &str) -> (String, String, String, String) {
    (rule.into(), severity.into(), object.into(), shown.into())
}

fn role(kind: &str, name: &str, rules: &str) -> String {
    format!(
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: {kind}\nmetadata:\n  name: {name}\nrules:\n{rules}"
    )
}

#[test]
fn role_grants_are_matched_as_the_api_server_matches_them() {
    let dir = tempfile::tempdir().unwrap();
    let rules = [
        role("ClusterRole", "all", "  - {apiGroups: ['*'], resources: ['*'], verbs: ['*']}\n"),
        // A rule with * resources reports only the wildcard.
        role("ClusterRole", "read-all", "  - {apiGroups: [''], resources: ['*'], verbs: [get]}\n"),
        role("ClusterRole", "readers", "  - {apiGroups: [''], resources: [secrets], verbs: [list]}\n"),
        role("Role", "ns-readers", "  - {apiGroups: ['*'], resources: [secrets], verbs: [watch]}\n"),
        // Named secrets, writes only, another group and a view role are not secret reads.
        role(
            "ClusterRole",
            "quiet",
            "  - {apiGroups: [''], resources: [secrets], resourceNames: [tls], verbs: [get]}\n  - {apiGroups: [''], resources: [secrets], verbs: [create]}\n  - {apiGroups: [apps], resources: [secrets], verbs: [get]}\n  - {apiGroups: ['', apps], resources: [pods, pods/log, deployments, configmaps], verbs: [get, list, watch]}\n  - {apiGroups: ['*'], resources: [deployments], verbs: [get]}\n",
        ),
        // */exec covers pods/exec but pods/* grants no subresource, as in the API server. A
        // nodes/proxy grant shows the kubelet verb it allows, not the rule's first verb.
        role("Role", "sub-all", "  - {apiGroups: [''], resources: ['pods/*'], verbs: [get, create]}\n"),
        role("Role", "shell", "  - {apiGroups: [''], resources: ['*/exec'], verbs: [get]}\n"),
        role("Role", "attach", "  - {apiGroups: [''], resources: ['*/attach'], verbs: [create]}\n"),
        role("ClusterRole", "kubelet", "  - {apiGroups: [''], resources: [nodes/proxy], verbs: [list, create]}\n"),
        // Escalation stays reported for named objects.
        role(
            "ClusterRole",
            "granter",
            "  - {apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], resourceNames: [cluster-admin], verbs: [bind]}\n",
        ),
        role("ClusterRole", "as-group", "  - {apiGroups: [''], resources: [groups], verbs: ['*']}\n"),
        role(
            "ClusterRole",
            "hooks",
            "  - {apiGroups: [admissionregistration.k8s.io], resources: [validatingwebhookconfigurations], verbs: [patch]}\n",
        ),
        role(
            "ClusterRole",
            "tokens",
            "  - {apiGroups: [''], resources: [serviceaccounts/token], verbs: [create]}\n",
        ),
        role("Role", "deployer", "  - {apiGroups: [apps, batch], resources: [deployments, jobs], verbs: [create, get]}\n"),
        // An aggregated ClusterRole has no rules of its own.
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: agg\naggregationRule:\n  clusterRoleSelectors: [{matchLabels: {a: b}}]\nrules: []\n".to_string(),
    ];
    write(dir.path(), "rbac.yaml", rules.join("---\n"));
    let (code, result) = json(dir.path(), &[]);
    assert_eq!(code, 3, "{result}");
    assert_eq!(result["files_scanned"], 1);
    assert_eq!(
        found(&result),
        vec![
            row(
                "rbac-escalation",
                "high",
                "ClusterRole/as-group",
                "impersonate groups"
            ),
            row(
                "rbac-escalation",
                "high",
                "ClusterRole/granter",
                "bind clusterroles"
            ),
            row(
                "rbac-escalation",
                "high",
                "ClusterRole/hooks",
                "patch validatingwebhookconfigurations"
            ),
            row(
                "rbac-escalation",
                "high",
                "ClusterRole/tokens",
                "create serviceaccounts/token"
            ),
            row(
                "rbac-exec",
                "high",
                "ClusterRole/kubelet",
                "create nodes/proxy"
            ),
            row("rbac-exec", "high", "Role/attach", "create pods/attach"),
            row("rbac-exec", "high", "Role/shell", "get pods/exec"),
            row(
                "rbac-secrets",
                "high",
                "ClusterRole/readers",
                "list secrets"
            ),
            row("rbac-secrets", "medium", "Role/ns-readers", "watch secrets"),
            row(
                "rbac-wildcard",
                "high",
                "ClusterRole/all",
                "verbs and resources"
            ),
            row("rbac-wildcard", "medium", "ClusterRole/as-group", "verbs"),
            row(
                "rbac-wildcard",
                "medium",
                "ClusterRole/read-all",
                "resources"
            ),
            row(
                "rbac-workloads",
                "medium",
                "Role/deployer",
                "create deployments"
            ),
        ]
    );
}

#[test]
fn bindings_services_ingresses_and_pod_settings_are_reported() {
    let dir = tempfile::tempdir().unwrap();
    let binding = |kind: &str, name: &str, role: &str, subject: &str| {
        format!("apiVersion: rbac.authorization.k8s.io/v1\nkind: {kind}\nmetadata:\n  name: {name}\n  namespace: apps\nroleRef: {{apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: {role}}}\nsubjects:\n  - {subject}\n")
    };
    let docs = [
        binding("ClusterRoleBinding", "admins", "cluster-admin", "{kind: ServiceAccount, name: ci, namespace: apps}"),
        binding("RoleBinding", "ns-admin", "cluster-admin", "{kind: User, name: dev}"),
        binding("ClusterRoleBinding", "open", "view", "{kind: Group, name: 'system:unauthenticated'}"),
        binding("ClusterRoleBinding", "everyone", "view", "{kind: Group, name: 'system:authenticated'}"),
        // A service account whose name looks like a group is not the group.
        binding("ClusterRoleBinding", "lookalike", "view", "{kind: ServiceAccount, name: 'system:masters', namespace: apps}"),
        binding("RoleBinding", "editors", "edit", "{kind: Group, name: team}"),
        "apiVersion: v1\nkind: Service\nmetadata:\n  name: web\n  namespace: default\nspec:\n  type: NodePort\n  externalIPs: [{ip: x}, 203.0.113.7]\n  ports: [{port: 80}]\n".to_string(),
        "apiVersion: v1\nkind: Service\nmetadata:\n  name: lb\nspec:\n  type: LoadBalancer\n  externalIPs: []\n".to_string(),
        "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: site\n  annotations:\n    nginx.ingress.kubernetes.io/server-snippet: 'return 200;'\n    nginx.ingress.kubernetes.io/rewrite-target: /\n    traefik.ingress.kubernetes.io/router.entrypoints: web\n".to_string(),
        format!("apiVersion: v1\nkind: Pod\nmetadata:\n  name: tuned\n  annotations:\n    container.apparmor.security.beta.kubernetes.io/b: unconfined\nspec:\n  automountServiceAccountToken: false\n  securityContext:\n    runAsNonRoot: true\n    seccompProfile: {{type: RuntimeDefault}}\n    sysctls: [{{name: net.core.somaxconn, value: '1024'}}, {{name: net.ipv4.tcp_syncookies, value: '1'}}, {{name: net/ipv4/tcp_fin_timeout, value: '30'}}]\n  containers:\n    - name: a\n      image: a:1{DIGEST}\n      resources: {{limits: {{cpu: 1, memory: 1Gi}}}}\n      securityContext: {{allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {{drop: [ALL]}}, procMount: Unmasked, appArmorProfile: {{type: Unconfined}}}}\n    - name: b\n      image: b:1{DIGEST}\n      resources: {{limits: {{cpu: 1, memory: 1Gi}}}}\n      securityContext: {{allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {{drop: [ALL]}}, procMount: Default}}\n"),
    ];
    write(dir.path(), "objects.yaml", docs.join("---\n"));
    let (code, result) = json(dir.path(), &[]);
    assert_eq!(code, 3, "{result}");
    assert_eq!(
        found(&result),
        vec![
            row("apparmor", "high", "Pod/tuned", "appArmorProfile"),
            row("apparmor", "high", "Pod/tuned", "appArmorProfile"),
            row("default-namespace", "low", "Service/web", "namespace"),
            row(
                "ingress-snippet",
                "medium",
                "Ingress/site",
                "nginx.ingress.kubernetes.io/server-snippet"
            ),
            row("node-port", "low", "Service/web", "type"),
            row(
                "privileged-binding",
                "high",
                "ClusterRoleBinding/admins",
                "cluster-admin"
            ),
            row(
                "privileged-binding",
                "high",
                "ClusterRoleBinding/open",
                "system:unauthenticated"
            ),
            row(
                "privileged-binding",
                "medium",
                "ClusterRoleBinding/everyone",
                "system:authenticated"
            ),
            row(
                "privileged-binding",
                "medium",
                "RoleBinding/ns-admin",
                "cluster-admin"
            ),
            row("proc-mount", "high", "Pod/tuned", "procMount"),
            row("service-external-ip", "high", "Service/web", "203.0.113.7"),
            row("unsafe-sysctl", "medium", "Pod/tuned", "net.core.somaxconn"),
        ]
    );
}

#[test]
fn network_policies_are_compared_across_the_files_of_one_scan() {
    let dir = tempfile::tempdir().unwrap();
    let deployment = |name: &str, ns: &str, labels: &str| {
        let ns = if ns.is_empty() {
            String::new()
        } else {
            format!("  namespace: {ns}\n")
        };
        format!("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {name}\n{ns}spec:\n  template:\n    metadata:\n      labels: {{{labels}}}\n    spec:\n      containers: []\n")
    };
    let policy = |name: &str, ns: &str, selector: &str| {
        let ns = if ns.is_empty() {
            String::new()
        } else {
            format!("  namespace: {ns}\n")
        };
        format!("apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: {name}\n{ns}spec:\n  podSelector: {selector}\n")
    };
    write(
        dir.path(),
        "apps/workloads.yaml",
        [
            deployment("api", "shop", "app: api"),
            deployment("worker", "shop", "app: worker, tier: back"),
            deployment("cache", "shop", "app: cache"),
            deployment("batch", "shop", "app: batch, tier: back"),
            // No policy in this namespace: policies may live elsewhere.
            deployment("alone", "other", "app: alone"),
            // No namespace and `namespace: default` are the same namespace.
            deployment("loose", "", "app: loose"),
            deployment("plain", "default", "app: plain"),
        ]
        .join("---\n"),
    );
    write(
        dir.path(),
        "net/policies.yaml",
        [
            policy("api", "shop", "{matchLabels: {app: api}}"),
            policy("back", "shop", "{matchExpressions: [{key: tier, operator: In, values: [back]}, {key: app, operator: NotIn, values: [batch]}]}"),
            policy("elsewhere", "web", "{}"),
            policy("plain", "", "{matchLabels: {app: plain}}"),
            policy("other-app", "default", "{matchLabels: {app: other}}"),
        ]
        .join("---\n"),
    );
    let (code, result) = json(dir.path(), &[]);
    assert_eq!(code, 3, "{result}");
    let mut rows: Vec<_> = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "network-policy")
        .map(|f| {
            (
                f["path"].as_str().unwrap().to_string(),
                f["object"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    rows.sort();
    assert_eq!(
        rows,
        vec![
            (
                "./apps/workloads.yaml".to_string(),
                "Deployment/batch".to_string()
            ),
            (
                "./apps/workloads.yaml".to_string(),
                "Deployment/cache".to_string()
            ),
            (
                "./apps/workloads.yaml".to_string(),
                "Deployment/loose".to_string()
            ),
        ]
    );
    // A default-deny policy selects every pod in its namespace.
    write(
        dir.path(),
        "net/deny.yaml",
        [policy("deny", "shop", "{}"), policy("deny", "", "{}")].join("---\n"),
    );
    let (_, result) = json(dir.path(), &[]);
    assert!(
        !result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "network-policy"),
        "{result}"
    );
}

#[test]
fn only_files_with_checked_kinds_count_and_large_json_data_is_skipped() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "crd.yaml",
        "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata:\n  name: x\n---\napiVersion: policy/v1\nkind: PodDisruptionBudget\nmetadata:\n  name: y\n",
    );
    let (code, result) = json(dir.path(), &[]);
    assert_eq!(
        (code, &result["files_scanned"]),
        (2, &Value::from(0)),
        "{result}"
    );
    // Named as a PATH, it is listed as skipped rather than read as clean.
    let (_, result) = json(dir.path(), &["crd.yaml"]);
    assert_eq!(result["skipped"][0]["path"], "crd.yaml", "{result}");

    let big = format!(
        "{{\"apiVersion\": \"v1\", \"kind\": \"List\", \"data\": \"{}\"}}",
        "x".repeat(1_100_000)
    );
    write(dir.path(), "schema.json", &big);
    write(
        dir.path(),
        "big.yaml",
        format!(
            "apiVersion: v1\nkind: ConfigMap\ndata:\n  a: '{}'\n",
            "x".repeat(1_100_000)
        ),
    );
    let (code, result) = json(dir.path(), &[]);
    assert_eq!(code, 2, "{result}");
    assert_eq!(result["skipped"][0]["path"], "./schema.json", "{result}");
    assert_eq!(result["errors"][0]["path"], "./big.yaml", "{result}");
    assert_eq!(result["errors"].as_array().unwrap().len(), 1, "{result}");
    // Named as a PATH, a large JSON file is an error.
    let (_, result) = json(dir.path(), &["schema.json"]);
    assert_eq!(result["errors"][0]["path"], "schema.json", "{result}");
}

#[test]
fn a_file_that_spends_its_budget_on_unchecked_kinds_is_an_error_not_clean() {
    let dir = tempfile::tempdir().unwrap();
    // Aliases repeat an unchecked-kind object until the work budget runs out, before the
    // privileged Pod in the second document is read.
    let filler: String = (0..1000).map(|k| format!("k{k}: 1, ")).collect();
    let bomb = format!(
        "apiVersion: v1\nkind: List\nl0: &a0 {{{filler}apiVersion: policy/v1, kind: PodDisruptionBudget}}\nitems: [{}]\n",
        vec!["*a0"; 150_000].join(", ")
    );
    let bomb = bomb + "---\napiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers: [{name: c, image: x, securityContext: {privileged: true}}]\n";
    write(dir.path(), "bomb.yaml", bomb);
    write(
        dir.path(),
        "svc.yaml",
        "apiVersion: v1\nkind: Service\nmetadata: {name: s}\nspec: {ports: [{port: 80}]}\n",
    );
    let (code, result) = json(dir.path(), &[]);
    assert_eq!(code, 2, "{result}");
    assert_eq!(result["errors"][0]["path"], "./bomb.yaml", "{result}");
    let (code, result) = json(dir.path(), &["bomb.yaml"]);
    assert_eq!(code, 2, "{result}");
    assert_eq!(result["errors"][0]["path"], "bomb.yaml", "{result}");
    assert!(result["skipped"].as_array().unwrap().is_empty(), "{result}");
}

#[test]
fn workload_and_role_escalation_findings_keep_their_own_messages() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "pod.yaml",
        format!("apiVersion: v1\nkind: Pod\nmetadata: {{name: p}}\nspec:\n  containers: [{{name: c, image: x{DIGEST}}}]\n"),
    );
    write(
        dir.path(),
        "role.yaml",
        role(
            "Role",
            "r",
            "- apiGroups: [\"\"]\n  resources: [serviceaccounts/token]\n  verbs: [create]\n",
        ),
    );
    let (_, result) = json(dir.path(), &[]);
    let message = |rule: &str| {
        result["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["rule"] == rule)
            .unwrap_or_else(|| panic!("no {rule}: {result}"))["message"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert!(
        message("privilege-escalation").starts_with("allowPrivilegeEscalation is not set to false"),
        "{result}"
    );
    assert!(
        message("rbac-escalation").starts_with("A role grants a permission"),
        "{result}"
    );
}
